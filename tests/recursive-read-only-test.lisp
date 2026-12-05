;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; volumeMount.recursiveReadOnly: validation as the API server does it, and the
;;;; CRI mount it asks the runtime for.

(in-package #:gr8s/tests)
(def-suite recursive-read-only :in gr8s)
(in-suite recursive-read-only)

(defun rro-pod-object (&rest mount-fields)
  "Return a Pod object mounting emptyDir data at /data with MOUNT-FIELDS."
  (let ((mount (gr8s.resources::core-object "name" "data" "mountPath" "/data")))
    (loop for (key value) on mount-fields by #'cddr do (setf (gethash key mount) value))
    (gr8s.resources::core-object
     "apiVersion" "v1" "kind" "Pod" "metadata" (gr8s.resources::core-object "name" "rro" "namespace" "default")
     "spec" (gr8s.resources::core-object
             "volumes" (vector (gr8s.resources::core-object "name" "data" "emptyDir" (gr8s.resources::core-object)))
             "containers" (vector (gr8s.resources::core-object "name" "app" "image" "busybox" "volumeMounts" (vector mount)))))))

(test recursive-read-only-mounts-are-validated-as-the-api-server-does
  (dolist (mode '("Disabled" "IfPossible" "Enabled"))
    (is (gr8s.model::pod-name (parse-pod (rro-pod-object "readOnly" t "recursiveReadOnly" mode)))))
  (is (gr8s.model::pod-name (parse-pod (rro-pod-object "recursiveReadOnly" "Disabled"))))
  (is (gr8s.model::pod-name (parse-pod (rro-pod-object "readOnly" t "recursiveReadOnly" "Enabled" "mountPropagation" "None"))))
  (dolist (fields '(("readOnly" t "recursiveReadOnly" "Always")
                    ("recursiveReadOnly" "Enabled")
                    ("readOnly" nil "recursiveReadOnly" "IfPossible")
                    ("readOnly" t "recursiveReadOnly" "Enabled" "mountPropagation" "HostToContainer")))
    (signals kubernetes-error (parse-pod (apply #'rro-pod-object fields)))))

(test recursive-read-only-reaches-the-cri-mount
  (flet ((rro (&rest fields)
           (gr8s.kubelet::container-mount-recursive-read-only-p
            (aref (gethash "volumeMounts" (aref (gethash "containers" (gethash "spec" (gr8s.model::pod-to-object (parse-pod (apply #'rro-pod-object fields))))) 0)) 0))))
    (is (rro "readOnly" t "recursiveReadOnly" "Enabled"))
    (is (eq (gr8s.kubelet::recursive-read-only-mounts-supported-p) (rro "readOnly" t "recursiveReadOnly" "IfPossible")))
    (is (not (rro "readOnly" t "recursiveReadOnly" "Disabled")))
    (is (not (rro "readOnly" t))))
  (let* ((root (uiop:ensure-directory-pathname
                (format nil "/tmp/gr8s-rro-~36R" (random (expt 36 8) (make-random-state t)))))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root root))
         (pod (let ((pod (parse-pod (rro-pod-object "readOnly" t "recursiveReadOnly" "Enabled"))))
                (setf (gr8s.model::pod-uid pod) "uid-rro")
                pod)))
    (unwind-protect
         (let ((mount (first (gr8s.kubelet::containerd-pod-mounts runtime pod (aref (pod-containers pod) 0)))))
           (is (slot-value mount 'gr8s.cri.v1::readonly))
           (is (slot-value mount 'gr8s.cri.v1::recursive-read-only))
           (is (equal "/data" (slot-value mount 'gr8s.cri.v1::container-path))))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore))))

(test recursive-read-only-follows-the-runtime-handler-and-shows-in-status
  ;; As the kubelet resolves it: the handler's reported support decides IfPossible and Enabled.
  (let ((mount (lambda (mode) (gr8s.resources::core-object "name" "data" "mountPath" "/data" "readOnly" t "recursiveReadOnly" mode))))
    (is-true (gr8s.kubelet::container-mount-recursive-read-only-p (funcall mount "IfPossible") (constantly t)))
    (is-false (gr8s.kubelet::container-mount-recursive-read-only-p (funcall mount "IfPossible") (constantly nil)))
    (is-true (gr8s.kubelet::container-mount-recursive-read-only-p (funcall mount "Enabled") (constantly t)))
    (signals gr8s.kubelet::container-config-error
      (gr8s.kubelet::container-mount-recursive-read-only-p (funcall mount "Enabled") (constantly nil)))
    (is-false (gr8s.kubelet::container-mount-recursive-read-only-p (funcall mount "Disabled") (constantly t))))
  ;; The handler's support comes from the runtime's CRI Status, by the Pod's handler name.
  (let* ((runtime (gr8s.runtime.containerd::make-containerd-runtime :socket-path "/nonexistent/containerd.sock"))
         (gr8s.kubelet::*runtime-handler-features*
           (list "/nonexistent/containerd.sock" (get-universal-time) '(("" nil t) ("runc-rro" t t)))))
    (is-false (gr8s.kubelet::runtime-handler-recursive-read-only-p runtime nil))
    (is-true (gr8s.kubelet::runtime-handler-recursive-read-only-p runtime "runc-rro"))
    (is-false (gr8s.kubelet::runtime-handler-recursive-read-only-p runtime "missing")))
  ;; A runtime that can't be asked leaves it to the kernel.
  (let ((gr8s.kubelet::*runtime-handler-features* nil))
    (is (eq :unknown (gr8s.kubelet::runtime-handler-recursive-read-only-p
                      (gr8s.runtime.containerd::make-containerd-runtime :socket-path "/nonexistent/other.sock") nil))))
  ;; status.containerStatuses[].volumeMounts: what the runtime really mounted.
  (let* ((container (gr8s.resources::core-object
                     "name" "app"
                     "volumeMounts" (vector (gr8s.resources::core-object "name" "data" "mountPath" "/data" "readOnly" t
                                                                         "recursiveReadOnly" "IfPossible")
                                            (gr8s.resources::core-object "name" "cache" "mountPath" "/cache" "readOnly" t)
                                            (gr8s.resources::core-object "name" "scratch" "mountPath" "/scratch"))))
         (info (gr8s.runtime.containerd::make-cri-container-info
                :name "app" :mounts '(("/data" t t) ("/cache" t nil) ("/scratch" nil nil))))
         (statuses (gr8s.runtime.containerd::container-volume-mount-statuses container info)))
    (is (= 3 (length statuses)))
    (is (equal "Enabled" (gethash "recursiveReadOnly" (aref statuses 0))))
    (is (equal "Disabled" (gethash "recursiveReadOnly" (aref statuses 1))))
    (is (null (nth-value 1 (gethash "recursiveReadOnly" (aref statuses 2)))))
    (is (eq nil (gethash "readOnly" (aref statuses 2))))
    (is (equal "/scratch" (gethash "mountPath" (aref statuses 2))))))
