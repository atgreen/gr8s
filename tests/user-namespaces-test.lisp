;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; spec.hostUsers: validation as the API server does it, the distinct and stable
;;;; host ID block each user-namespaced Pod gets, and the CRI namespace options
;;;; that carry it to the sandbox and every container.

(in-package #:gr8s/tests)
(def-suite user-namespaces :in gr8s)
(in-suite user-namespaces)

(defun userns-pod (name &rest spec-fields)
  "Parse a Pod NAME with SPEC-FIELDS, giving it a UID of its own."
  (let ((object (com.inuoe.jzon:parse *valid-pod-json*)))
    (setf (gethash "name" (gethash "metadata" object)) name)
    (loop for (key value) on spec-fields by #'cddr do (setf (gethash key (gethash "spec" object)) value))
    (let ((pod (parse-pod object)))
      (setf (gr8s.model::pod-uid pod) (format nil "uid-~A" name))
      pod)))

(test host-users-is-validated-as-the-api-server-does
  (is (gr8s.kubelet::pod-host-users-p (userns-pod "default")))
  (is (gr8s.kubelet::pod-host-users-p (userns-pod "shared" "hostUsers" t)))
  (is (not (gr8s.kubelet::pod-host-users-p (userns-pod "own" "hostUsers" nil))))
  (dolist (field '("hostNetwork" "hostPID" "hostIPC"))
    (signals kubernetes-error (userns-pod "conflict" "hostUsers" nil field t))
    (is (gr8s.model::pod-name (userns-pod "allowed" "hostUsers" t field t))))
  (signals kubernetes-error (userns-pod "bad" "hostUsers" "no")))

(test each-user-namespaced-pod-gets-a-distinct-stable-block
  (let* ((root (uiop:ensure-directory-pathname
                (format nil "/tmp/gr8s-userns-~36R" (random (expt 36 8) (make-random-state t)))))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root root))
         (first (userns-pod "first" "hostUsers" nil))
         (second (userns-pod "second" "hostUsers" nil)))
    (unwind-protect
         (flet ((host-id (pod)
                  (let ((namespace (gr8s.kubelet::containerd-pod-user-namespace runtime pod)))
                    (is (= gr8s.cri.v1::+namespacemode-pod+ (gr8s.cri.v1::mode namespace)))
                    (dolist (mappings (list (gr8s.cri.v1::uids namespace) (gr8s.cri.v1::gids namespace)))
                      (is (= 1 (length mappings)))
                      (is (= 0 (gr8s.cri.v1::container-id (first mappings))))
                      (is (= 65536 (gr8s.cri.v1::proto-id-mapping-length (first mappings)))))
                    (gr8s.cri.v1::host-id (first (gr8s.cri.v1::uids namespace))))))
           (let ((one (host-id first)) (two (host-id second)))
             ;; Host ID 0 is never mapped, and two Pods never share a block.
             (is (= 65536 one))
             (is (= 131072 two))
             ;; A Pod keeps its block, and a restarted agent finds it again.
             (is (= one (host-id first)))
             (let ((restarted (gr8s.runtime.containerd::make-containerd-runtime :log-root root)))
               (is (= two (gr8s.cri.v1::host-id
                           (first (gr8s.cri.v1::uids (gr8s.kubelet::containerd-pod-user-namespace restarted second)))))))
             ;; Once its Pod is gone, a block is free again.
             (gr8s.kubelet::cleanup-pod-volumes runtime (pod-uid first))
             (is (= one (host-id (userns-pod "third" "hostUsers" nil)))))
           ;; A Pod in the node's user namespace asks for none.
           (is (null (gr8s.kubelet::containerd-pod-user-namespace runtime (userns-pod "host")))))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore))))

(test the-sandbox-and-every-container-use-the-pods-user-namespace
  (let* ((namespace (make-instance 'gr8s.cri.v1::user-namespace :mode gr8s.cri.v1::+namespacemode-pod+))
         (pod (userns-pod "own" "hostUsers" nil))
         (sandbox (gr8s.runtime.containerd::make-cri-pod-sandbox-config "own" "uid-own" "default" 0 "/tmp/logs" nil :userns namespace))
         (container (gr8s.kubelet::containerd-pod-security-context pod (aref (pod-containers pod) 0) :userns namespace)))
    (is (eq namespace (gr8s.cri.v1::userns-options
                       (gr8s.cri.v1::namespace-options
                        (gr8s.cri.v1::security-context (gr8s.cri.v1::linux sandbox))))))
    (is (eq namespace (gr8s.cri.v1::userns-options (gr8s.cri.v1::namespace-options container))))))

(test every-mount-of-a-user-namespaced-pod-is-idmapped
  ;; As the kubelet's applyPlatformSpecificContainerConfig does, so files keep their owners inside.
  (let* ((mapping (make-instance 'gr8s.cri.v1::id-mapping :host-id 65536 :container-id 0 :length 65536))
         (own (make-instance 'gr8s.cri.v1::user-namespace :mode gr8s.cri.v1::+namespacemode-pod+
                                                          :uids (list mapping) :gids (list mapping)))
         (mounts (list (make-instance 'gr8s.cri.v1::mount :container-path "/a" :host-path "/x")
                       (make-instance 'gr8s.cri.v1::mount :container-path "/b" :host-path "/y"))))
    (gr8s.kubelet::map-mounts-into-user-namespace mounts own)
    (dolist (mount mounts)
      (is (equal (list mapping) (gr8s.cri.v1::uidmappings mount)))
      (is (equal (list mapping) (gr8s.cri.v1::gidmappings mount))))
    ;; A Pod in the node's user namespace mounts as it always did.
    (let ((plain (list (make-instance 'gr8s.cri.v1::mount :container-path "/a" :host-path "/x"))))
      (gr8s.kubelet::map-mounts-into-user-namespace plain nil)
      (is (null (gr8s.cri.v1::uidmappings (first plain)))))))

(test user-namespaced-pod-starts-are-counted-as-the-kubelet-counts-them
  (let ((gr8s.kubelet::*kubelet-instrumentation* (gr8s.kubelet::make-kubelet-instrumentation)))
    (gr8s.kubelet::note-user-namespaced-pod-start t)
    (gr8s.kubelet::note-user-namespaced-pod-start nil)
    (let ((text (gr8s.kubelet::kubelet-instrumentation-text)))
      (is (search (format nil "kubelet_started_user_namespaced_pods_total 2~%") text))
      (is (search (format nil "kubelet_started_user_namespaced_pods_errors_total 1~%") text)))))

(test user-namespaces-use-the-kubelet-users-subordinate-ids
  ;; As getKubeletMappings: getsubids' one line, the same for UIDs and GIDs.
  (is (equal '(131072 7208960) (multiple-value-list (gr8s.kubelet::parse-getsubids-output (format nil "0: kubelet 131072 7208960~%")))))
  (signals error (gr8s.kubelet::parse-getsubids-output (format nil "0: kubelet 1 2~%1: kubelet 3 4~%")))
  (signals error (gr8s.kubelet::parse-getsubids-output "0: kubelet 1"))
  (let* ((root (uiop:ensure-directory-pathname
                (format nil "/tmp/gr8s-subids-~36R" (random (expt 36 8) (make-random-state t)))))
         (script (namestring (merge-pathnames "getsubids" root)))
         (saved (list gr8s.kubelet::*user-namespace-ids-per-pod* gr8s.kubelet::*user-namespace-first-id*
                      gr8s.kubelet::*user-namespace-id-count*)))
    (ensure-directories-exist root)
    (flet ((ids (uids &optional (gids uids))
             (with-open-file (out script :direction :output :if-exists :supersede)
               (format out "#!/bin/sh~%if [ \"$1\" = -g ]; then echo '0: kubelet ~A'; else echo '0: kubelet ~A'; fi~%" gids uids))
             (sb-posix:chmod script #o755)))
      (unwind-protect
           (let ((gr8s.kubelet::*getsubids-command* script)
                 (gr8s.kubelet::*kubelet-user-p* (constantly t)))
             ;; The kubelet user's range: 110 Pods' worth from 131072.
             (ids "131072 7208960")
             (is (equal '(131072 7208960) (multiple-value-list (gr8s.kubelet::configure-user-namespace-ids))))
             (let ((runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root root)))
               (is (= 131072 (gr8s.kubelet::containerd-user-namespace-host-id runtime "uid-a")))
               (is (= 196608 (gr8s.kubelet::containerd-user-namespace-host-id runtime "uid-b"))))
             ;; Mismatched, misaligned or too small ranges stop the node, as they stop the kubelet.
             (ids "131072 7208960" "196608 7208960")
             (signals error (gr8s.kubelet::configure-user-namespace-ids))
             (ids "100000 7208960")
             (signals error (gr8s.kubelet::configure-user-namespace-ids))
             (ids "131072 65536")
             (signals error (gr8s.kubelet::configure-user-namespace-ids))
             ;; idsPerPod sets the block size.
             (ids "262144 14417920")
             (gr8s.kubelet::configure-user-namespace-ids :ids-per-pod 131072)
             (is (= 131072 gr8s.kubelet::*user-namespace-ids-per-pod*))
             (signals error (gr8s.kubelet::configure-user-namespace-ids :ids-per-pod 1000))
             ;; No kubelet user: every ID from idsPerPod up, as before.
             (let ((gr8s.kubelet::*kubelet-user-p* (constantly nil)))
               (is (equal (list 65536 (- (expt 2 32) 65536))
                          (multiple-value-list (gr8s.kubelet::configure-user-namespace-ids))))))
        (setf gr8s.kubelet::*user-namespace-ids-per-pod* (first saved)
              gr8s.kubelet::*user-namespace-first-id* (second saved)
              gr8s.kubelet::*user-namespace-id-count* (third saved))
        (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))))

;; KEP-127: as upstream's userns manager, a hostUsers: false Pod is refused on a handler the
;; runtime says lacks user namespaces; a runtime that can't say is trusted.
(test host-users-false-needs-a-handler-with-user-namespaces
  (let* ((root (uiop:ensure-directory-pathname
                (format nil "/tmp/gr8s-userns-~36R" (random (expt 36 8) (make-random-state t)))))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root root))
         (gr8s.kubelet::*runtime-handler-features*
           (list (gr8s.runtime.containerd::containerd-runtime-socket-path runtime) (get-universal-time)
                 '(("" t t) ("runc-plain" t nil)))))
    (unwind-protect
         (progn
           (is (gr8s.kubelet::containerd-pod-user-namespace runtime (userns-pod "default-handler" "hostUsers" nil)))
           (let ((pod (userns-pod "plain" "hostUsers" nil)))
             (with-replaced-functions ((gr8s.kubelet::pod-runtime-handler (lambda (pod) (declare (ignore pod)) "runc-plain")))
               (handler-case (progn (gr8s.kubelet::containerd-pod-user-namespace runtime pod)
                                    (fail "a handler without user namespaces ran the Pod"))
                 (gr8s.runtime:runtime-error (condition)
                   (is (equal "can't set `spec.hostUsers: false`, RuntimeClass handler \"runc-plain\" does not support user namespaces"
                              (gr8s.runtime:runtime-error-message condition))))))
             ;; A Pod sharing the node's user namespace needs nothing of the handler.
             (with-replaced-functions ((gr8s.kubelet::pod-runtime-handler (lambda (pod) (declare (ignore pod)) "runc-plain")))
               (is (null (gr8s.kubelet::containerd-pod-user-namespace runtime (userns-pod "host")))))))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore))))
