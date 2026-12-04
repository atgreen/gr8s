;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Collect supported background owner-reference dependents and resources in
;;;; deleted namespaces. Only the authoritative control plane runs this pass;
;;;; node resource projections must never infer owner existence from local state.

(in-package #:gr8s.controllers)

(defun referenced-owner-state (store namespace owner)
  "Return :LIVE, :ABSENT or :UNKNOWN for an exact, namespace-correct owner UID."
  (let ((custom (crd-referenced-owner-state store namespace owner)))
    (when custom (return-from referenced-owner-state custom)))
  (let* ((kind (gethash "kind" owner)) (version (gethash "apiVersion" owner))
         (type (find-if (lambda (type) (and (equal kind (second type)) (equal version (third type))))
                        *stored-resource-types*))
         (object
           (handler-case
               (cond ((and (equal version "v1") (equal kind "Pod"))
                      (pod-to-object (get-pod store namespace (gethash "name" owner))))
                     (type (get-core-resource store (first type) (when (fourth type) namespace)
                                              (gethash "name" owner)))
                     (t (return-from referenced-owner-state :unknown)))
             (kubernetes-error (condition)
               (if (= 404 (kubernetes-error-status-code condition)) nil (error condition))))))
    (if (and object (equal (gethash "uid" owner) (gethash "uid" (gethash "metadata" object))))
        :live :absent)))

(defun api-object-orphaned-p (store object)
  "Recognize deleted namespaces and dependents whose every known owner is absent."
  (let* ((metadata (gethash "metadata" object)) (namespace (gethash "namespace" metadata))
         (owners (gethash "ownerReferences" metadata)))
    (or (and namespace (pod-store-in-cluster-config store)
             (handler-case (progn (get-core-resource store "namespaces" nil namespace) nil)
               (kubernetes-error (condition)
                 (if (= 404 (kubernetes-error-status-code condition)) t (error condition)))))
        (and owners (not (eq owners 'null)) (plusp (length owners))
             (every (lambda (owner) (eq :absent (referenced-owner-state store namespace owner))) owners)))))

(defun dangling-owner-uids (store metadata)
  "Return the UIDs of absent owners in METADATA when a solid owner keeps the dependent alive."
  (let* ((namespace (gethash "namespace" metadata))
         (owners (let ((value (gethash "ownerReferences" metadata #()))) (if (eq value 'null) #() value)))
         (absent (and (> (length owners) 1)
                      (remove-if-not (lambda (owner) (eq :absent (referenced-owner-state store namespace owner)))
                                     (coerce owners 'list)))))
    ;; A dependent every owner of which is absent is collected whole, not patched.
    (when (and absent (dependent-has-solid-owner-p store namespace metadata (gethash "uid" (first absent)))
               (< (length absent) (length owners)))
      (mapcar (lambda (owner) (gethash "uid" owner)) absent))))

(defun drop-dangling-owner-references (store resource object)
  "Remove references to absent owners from OBJECT, as the upstream collector patches them out."
  (let ((uids (dangling-owner-uids store (gethash "metadata" object))))
    (when uids
      (handler-case
          (update-owned-workload store resource object
            (lambda (current)
              (unless (equal (gethash "resourceVersion" (gethash "metadata" object))
                             (gethash "resourceVersion" (gethash "metadata" current)))
                (gr8s.resources::core-resource-error 409 "Conflict" "Dependent changed during owner inspection"))
              (setf (gethash "ownerReferences" (gethash "metadata" current))
                    (remove-if (lambda (reference) (member (gethash "uid" reference) uids :test #'equal))
                               (gethash "ownerReferences" (gethash "metadata" current) #())))
              current))
        (kubernetes-error (condition)
          (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition)))))))

(defun collector-resource-view (store resource)
  "Capture immutable rows for read-only owner inspection, retaining collection order."
  (let ((rows
          (gr8s.store::with-store-lock (store)
            (gr8s.resources::expire-core-events-unlocked store)
            (loop for key being the hash-keys of (gr8s.store::pod-store-resources store)
                  using (hash-value object)
                  when (equal resource (first key))
                    collect (let ((metadata (gethash "metadata" object)))
                              (cons (format nil "~A/~A" (gethash "namespace" metadata) (gethash "name" metadata))
                                    object))))))
    (mapcar #'cdr (sort rows #'string< :key #'car))))

(defun collect-orphaned-api-objects (reconciler)
  "Converge background deletion for supported dependents in the control-plane store."
  (let ((store (reconciler-store reconciler)))
    (dolist (pod (list-pods store))
      (dolist (uid (dangling-owner-uids store (gethash "metadata" (pod-to-object pod))))
        (remove-pod-owner-reference store pod uid))
      (when (api-object-orphaned-p store (pod-to-object pod))
        (handler-case (delete-controller-pod reconciler (pod-namespace pod) (pod-name pod) "generic-garbage-collector" :uid (pod-uid pod))
          (kubernetes-error (condition)
            (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition))))))
    (dolist (type *stored-resource-types*)
      (let ((resource (first type)))
        (dolist (object (collector-resource-view store resource))
          (drop-dangling-owner-references store resource object)
          (when (api-object-orphaned-p store object)
            (let* ((metadata (gethash "metadata" object)) (name (gethash "name" metadata))
                   (namespace (gethash "namespace" metadata)))
              (handler-case (when (controller-delete-allowed-p store resource namespace name "generic-garbage-collector")
                              (delete-core-resource store resource namespace name :uid (gethash "uid" metadata)
                                                    :resource-version (gethash "resourceVersion" metadata)))
                (kubernetes-error (condition)
                  (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition)))))))))))

;;; Pods on Nodes that are gone (podster-k988)

(defparameter +absent-node-quarantine-seconds+ 40
  "How long a Node must stay absent before its Pods are collected: as Kubernetes' Pod
garbage collector waits, so a Node removed and registered again at once keeps its Pods.")

(defvar *absent-nodes-first-seen* (make-hash-table :test #'equal)
  "When each absent Node a Pod is still bound to was first seen absent, by name.")

(defun collect-pods-on-absent-nodes (reconciler &key (now (get-universal-time))
                                                     (quarantine +absent-node-quarantine-seconds+))
  "Delete Pods bound to a Node that no longer exists, as Kubernetes' Pod garbage collector
does, once the Node has been absent for QUARANTINE seconds. Nothing runs them and no
agent will report them, so they would otherwise stay bound for good, not ready but
counted by their controllers. Their controllers create replacements the scheduler places.
Returns the number of Pods deleted."
  (let* ((store (reconciler-store reconciler))
         (absent (loop for pod in (list-pods store)
                       for node = (pod-node-name pod)
                       when (and node (plusp (length node)) (node-gone-p store node))
                         collect (cons node pod)))
         (deleted 0))
    ;; Forget Nodes that came back, or that no Pod waits on any more.
    (loop for node being the hash-keys of *absent-nodes-first-seen*
          unless (assoc node absent :test #'equal)
            do (remhash node *absent-nodes-first-seen*))
    (loop for (node . pod) in absent
          for since = (or (gethash node *absent-nodes-first-seen*)
                          (setf (gethash node *absent-nodes-first-seen*) now))
          when (>= (- now since) quarantine)
            do (handler-case
                   (progn
                     ;; As upstream's Pod garbage collector: Failed, with the reason (KEP-3329).
                     (gr8s.resources::record-pod-disruption-target store pod "DeletionByPodGC" "PodGC: node no longer exists" :fail t)
                     (when (delete-controller-pod reconciler (pod-namespace pod) (pod-name pod)
                                                  "pod-garbage-collector" :uid (pod-uid pod))
                       (incf deleted)))
                 (kubernetes-error (condition)
                   (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition)))))
    deleted))

;;; Terminating Pods on out-of-service Nodes (KEP-2268)

(defun collect-terminating-pods-on-out-of-service-nodes (reconciler)
  "Force-delete the terminating Pods of Nodes that are not ready and carry the
node.kubernetes.io/out-of-service taint, as Kubernetes' Pod garbage collector does for a
non-graceful node shutdown: they are marked Failed with a DisruptionTarget condition, and
their volumes may then be detached at once. Returns the number of Pods deleted."
  (let ((store (reconciler-store reconciler)) (deleted 0))
    (dolist (pod (list-pods store) deleted)
      (let* ((node-name (pod-node-name pod))
             (node (and node-name (plusp (length node-name)) (get-node store node-name))))
        (when (and node (not (node-record-ready-p node))
                   (gr8s.resources::node-out-of-service-p node)
                   (gethash "deletionTimestamp" (gethash "metadata" (pod-to-object pod))))
          (handler-case
              (progn
                (gr8s.resources::record-pod-disruption-target store pod "DeletionByPodGC" "PodGC: node is out-of-service" :fail t)
                (when (delete-controller-pod reconciler (pod-namespace pod) (pod-name pod)
                                             "pod-garbage-collector" :uid (pod-uid pod) :grace-period 0)
                  (incf deleted)))
            (kubernetes-error (condition)
              (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition)))))))))
