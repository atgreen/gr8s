;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; spec.hostUsers: false (UserNamespacesSupport, GA in v1.36) runs a Pod in a user
;;;; namespace of its own. As the kubelet's userns manager does, each such Pod on a
;;;; node gets a distinct block of idsPerPod (65536 by default) host IDs, mapped to IDs
;;;; from 0 inside, and keeps it for its lifetime; the runtime maps the volumes it
;;;; mounts with idmapped mounts, so files stay owned by the IDs they have inside the Pod.
;;;; The blocks come from the subordinate IDs the host gives the user "kubelet", read
;;;; with getsubids as the kubelet reads them, so they never overlap another user's; a
;;;; host with no such user, or no getsubids, gives all IDs from idsPerPod up.

(in-package #:gr8s.kubelet)

(defvar *user-namespace-lock* (bt:make-lock "Pod user namespace allocation")
  "Serializes choosing a block, so two Pods starting together can't take the same one.")

(defparameter +user-namespace-length+ 65536
  "The kubelet's default userNamespaces.idsPerPod, of which any setting is a multiple.")

(defparameter +kubelet-default-max-pods+ 110
  "The kubelet's default maxPods, which the user namespace IDs must be able to serve.")

(defvar *user-namespace-ids-per-pod* +user-namespace-length+
  "The host IDs each user-namespaced Pod maps (userNamespaces.idsPerPod).")

(defvar *user-namespace-first-id* +user-namespace-length+
  "The first host ID Pods' user namespaces may use.")

(defvar *user-namespace-id-count* (- (expt 2 32) +user-namespace-length+)
  "How many host IDs from *USER-NAMESPACE-FIRST-ID* Pods' user namespaces may use.")

(defparameter *getsubids-command* "getsubids"
  "The program that reports a user's subordinate IDs, from shadow-utils, as the kubelet runs it.")

(defun parse-getsubids-output (text)
  "The first ID and count in getsubids' TEXT, \"0: kubelet FIRST COUNT\", as the kubelet's
parseGetSubIdsOutput reads it; signals an error for anything else."
  (let ((lines (uiop:split-string (string-trim '(#\Newline) text) :separator '(#\Newline))))
    (unless (= 1 (length lines))
      (error "error parsing line ~S: it must contain only one line" text))
    (let ((parts (remove "" (uiop:split-string (first lines) :separator '(#\Space #\Tab)) :test #'string=)))
      (unless (= 4 (length parts)) (error "invalid line ~S" text))
      (flet ((number (part)
               (let ((value (ignore-errors (parse-integer part))))
                 (unless (and value (<= 0 value #xffffffff)) (error "invalid line ~S" text))
                 value)))
        (values (number (third parts)) (number (fourth parts)))))))

(defvar *kubelet-user-p* (lambda () (and (ignore-errors (sb-posix:getpwnam "kubelet")) t))
  "Whether the host has a user named kubelet; tests replace it.")

(defun find-executable (name)
  "NAME's path on PATH, or NIL."
  (loop for directory in (uiop:split-string (or (uiop:getenv "PATH") "") :separator ":")
        for candidate = (and (plusp (length directory))
                             (probe-file (merge-pathnames name (uiop:ensure-directory-pathname directory))))
        when candidate return (namestring candidate)))

(defun kubelet-subordinate-ids (ids-per-pod)
  "(values first count) of the host IDs Pods' user namespaces may use, as the kubelet's
getKubeletMappings finds them: the user kubelet's subordinate IDs from getsubids, which must
be the same for UIDs and GIDs; all IDs from IDS-PER-POD up when there is no such user or no
getsubids."
  (let ((defaults (list ids-per-pod (- (expt 2 32) ids-per-pod)))
        (command (if (find #\/ *getsubids-command*) *getsubids-command* (find-executable *getsubids-command*))))
    (if (or (not (funcall *kubelet-user-p*)) (null command) (null (probe-file command)))
        (values-list defaults)
        (let ((uids (uiop:run-program (list command "kubelet") :output :string))
              (gids (uiop:run-program (list command "-g" "kubelet") :output :string)))
          (unless (string= uids gids)
            (error "error configuring kubelet user \"kubelet\": uids and gids mapping mismatch"))
          (parse-getsubids-output uids)))))

(defun configure-user-namespace-ids (&key (ids-per-pod +user-namespace-length+) (max-pods +kubelet-default-max-pods+))
  "Choose the host IDs Pods' user namespaces use, checking them as the kubelet's userns manager
does: whole blocks of IDS-PER-POD, enough for MAX-PODS Pods. Signals an error otherwise."
  (unless (and (integerp ids-per-pod) (plusp ids-per-pod) (zerop (mod ids-per-pod +user-namespace-length+)))
    (error "userNamespaces.idsPerPod must be a positive multiple of ~D, not ~A" +user-namespace-length+ ids-per-pod))
  (multiple-value-bind (first count) (kubelet-subordinate-ids ids-per-pod)
    (unless (zerop (mod first ids-per-pod))
      (error "kubelet user assigned ID ~D is not a multiple of ~D" first ids-per-pod))
    (unless (zerop (mod count ids-per-pod))
      (error "kubelet user assigned IDs length ~D is not a multiple of ~D" count ids-per-pod))
    (when (< (floor count ids-per-pod) max-pods)
      (error "kubelet user assigned IDs are not enough to support ~D pods" max-pods))
    (bt:with-lock-held (*user-namespace-lock*)
      (setf *user-namespace-ids-per-pod* ids-per-pod
            *user-namespace-first-id* first
            *user-namespace-id-count* count))
    (values first count)))

(defun pod-host-users-p (pod)
  "Return whether POD shares the node's user namespace, as it does unless hostUsers is false."
  (multiple-value-bind (value present) (gethash "hostUsers" (gethash "spec" (pod-to-object pod)))
    (not (and present (null value)))))

(defun validate-pod-host-users (spec)
  "Validate spec.hostUsers as the API server does: a Pod with its own user namespace can't share the
node's network, PID or IPC namespaces."
  (multiple-value-bind (value present) (gethash "hostUsers" spec)
    (when present
      (when (eq value 'null) (remhash "hostUsers" spec) (return-from validate-pod-host-users nil))
      (unless (member value '(t nil)) (invalid-pod "spec.hostUsers must be boolean"))
      (unless value
        (dolist (field '("hostNetwork" "hostPID" "hostIPC"))
          (when (eq t (gethash field spec))
            (invalid-pod "spec.~A: Forbidden: when `hostUsers` is false" field)))))))

(defun containerd-user-namespace-path (runtime uid)
  "Return where UID's host ID block is recorded, beside its logs, which outlive container restarts.
It has a file type, since an atomic rename merges a missing one from the temporary file."
  (merge-pathnames "user-namespace.id" (containerd-pod-log-directory runtime uid)))

(defun containerd-user-namespace-host-id (runtime uid)
  "Return the first host ID of UID's user namespace, choosing the lowest free block the first time.
A block is taken while any Pod directory under the log root records it."
  (bt:with-lock-held (*user-namespace-lock*)
    (let ((path (containerd-user-namespace-path runtime uid)))
      (or (ignore-errors (parse-integer (uiop:read-file-string path)))
          (let* ((used (loop for file in (directory (merge-pathnames "*/user-namespace.id" (containerd-runtime-log-root runtime)))
                             for value = (ignore-errors (parse-integer (uiop:read-file-string file)))
                             when value collect value))
                 (block (loop for index from 0 below (floor *user-namespace-id-count* *user-namespace-ids-per-pod*)
                              for first = (+ *user-namespace-first-id* (* index *user-namespace-ids-per-pod*))
                              unless (member first used) return first)))
            (unless block (error 'runtime-error :message "No user namespace block is free on this node"))
            (ensure-directories-exist path)
            (write-private-text-atomically path (write-to-string block))
            block)))))

(defun containerd-pod-user-namespace (runtime pod)
  "Return the CRI UserNamespace for POD: its own mapping when hostUsers is false, else the node's."
  (if (pod-host-users-p pod)
      nil
      (let ((handler (pod-runtime-handler pod)))
        ;; As upstream's userns manager: a handler the runtime says lacks user namespaces can't run
        ;; the Pod (KEP-127). A runtime that can't say is trusted, as before.
        (unless (runtime-handler-user-namespaces-p runtime handler)
          (error 'runtime-error
                 :message (if (plusp (length (or handler "")))
                              (format nil "can't set `spec.hostUsers: false`, RuntimeClass handler ~S does not support user namespaces" handler)
                              "can't set `spec.hostUsers: false`, runtime does not support user namespaces")))
       (let ((first (containerd-user-namespace-host-id runtime (pod-uid pod))))
        (flet ((mapping () (make-instance 'gr8s.cri.v1::id-mapping :host-id first :container-id 0
                                                                   :length *user-namespace-ids-per-pod*)))
          (make-instance 'gr8s.cri.v1::user-namespace :mode gr8s.cri.v1::+namespacemode-pod+
                                                      :uids (list (mapping)) :gids (list (mapping))))))))

(defun release-containerd-user-namespace (runtime uid)
  "Free UID's host ID block for another Pod; its containers and sandbox are gone."
  (bt:with-lock-held (*user-namespace-lock*)
    (let ((path (containerd-user-namespace-path runtime uid)))
      (when (probe-file path) (delete-file path)))))

(defun map-mounts-into-user-namespace (mounts user-namespace)
  "Give each of MOUNTS USER-NAMESPACE's ID mappings, so the runtime idmaps it, as the kubelet's
applyPlatformSpecificContainerConfig does: files keep inside the Pod the owners they have on the node."
  (when (and user-namespace (= gr8s.cri.v1::+namespacemode-pod+ (gr8s.cri.v1::mode user-namespace)))
    (dolist (mount mounts)
      (setf (slot-value mount 'gr8s.cri.v1::uidmappings) (gr8s.cri.v1::uids user-namespace)
            (slot-value mount 'gr8s.cri.v1::gidmappings) (gr8s.cri.v1::gids user-namespace))))
  mounts)

(defun counting-user-namespaced-pod-starts (runtime pod converge)
  "Call CONVERGE on RUNTIME and POD, counting a sandbox it starts for a user-namespaced Pod and,
when the sync then fails, an error, as the kubelet's started_user_namespaced_pods metrics count them."
  (if (or (pod-host-users-p pod) (containerd-owned-sandbox runtime (pod-uid pod)))
      (funcall converge runtime pod)
      (let ((succeeded nil))
        (unwind-protect (multiple-value-prog1 (funcall converge runtime pod) (setf succeeded t))
          ;; A sync that started a sandbox, or failed trying to, counts.
          (when (or (not succeeded) (ignore-errors (containerd-owned-sandbox runtime (pod-uid pod))))
            (note-user-namespaced-pod-start succeeded))))))
