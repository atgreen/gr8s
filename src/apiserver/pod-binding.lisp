;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Serve pods/binding, with which a scheduler assigns a Pod to a Node, and the
;;;; deprecated read-only componentstatuses, which kubectl get cs reads.

(in-package #:gr8s.apiserver)

(defun pod-binding-admission (store namespace name binding &optional dry-run)
  "Offer the Binding's creation, CREATE pods/binding as upstream sends it, to the
mutating webhooks (podster-g4nm.40), saying whether it is a DRY-RUN. Return the
Binding they settle on, and the attributes to validate it with or NIL when nothing
selects the operation."
  (let ((attributes (admission-attributes-for store "CREATE" "pods" namespace name
                                              :subresource "binding" :kind "Binding" :kind-api-version "v1"
                                              :options (admission-request-options "CreateOptions")
                                              :dry-run dry-run)))
    (if (admission-active-p store attributes)
        (progn
          (setf (admission-object attributes) (admission-stamp-object attributes (copy-core-object binding)))
          (let ((mutated (admission-mutate store attributes)))
            (values (if (hash-table-p mutated) mutated binding) attributes)))
        (values binding nil))))

(defun pod-binding-response (store name namespace)
  "Bind a Pod to the Node its Binding names, as a scheduler does.
As upstream does, the mutating webhooks see the Binding first and the validating
ones see it last, after its own checks and before the Pod is bound."
  (let ((dry-run (core-resource-dry-run-p)))
    (multiple-value-bind (binding attributes)
        (pod-binding-admission store namespace name (core-resource-request-object "Binding") dry-run)
      (pod-binding-apply store name namespace binding attributes dry-run))))

(defun pod-binding-apply (store name namespace binding attributes &optional dry-run)
  "Check BINDING, let the validating webhooks of ATTRIBUTES refuse it, then bind the Pod,
unless it is a DRY-RUN, which checks everything and binds nothing (podster-g4nm.45)."
  (let* ((metadata (gethash "metadata" binding))
         (target (gethash "target" binding)))
    (unless (and (hash-table-p target) (stringp (gethash "name" target)) (plusp (length (gethash "name" target))))
      (core-resource-error 422 "Invalid" "Binding.target.name is required"))
    (unless (member (gethash "kind" target "Node") '("" "Node") :test #'equal)
      (core-resource-error 422 "Invalid" "Binding.target.kind must be Node"))
    (when (and (hash-table-p metadata) (gethash "name" metadata)
               (not (equal name (gethash "name" metadata))))
      (core-resource-error 400 "BadRequest" "Binding name does not match its URL"))
    (when attributes
      (setf (admission-object attributes) (admission-stamp-object attributes (copy-core-object binding)))
      (admission-validate store attributes))
    (let ((uid (and (hash-table-p metadata) (gethash "uid" metadata))))
      (with-store-lock (store)
        (let ((pod (get-pod-unlocked store namespace name)))
          (when (and uid (not (equal uid (pod-uid pod))))
            (core-resource-error 409 "Conflict" "Binding UID does not match Pod ~A" name))
          (when (deletion-requested-p pod)
            (core-resource-error 409 "Conflict" "Pod ~A is being deleted" name))
          (when (pod-node-name pod)
            (core-resource-error 409 "Conflict" "pod ~A is already assigned to node ~S" name (pod-node-name pod)))
          (when (pod-scheduling-gated-p pod)
            (core-resource-error 409 "Conflict" "pod ~A/~A has non-empty .spec.schedulingGates" namespace name))
          (unless (get-node-unlocked store (gethash "name" target))
            (core-resource-error 404 "NotFound" "Node ~S was not found" (gethash "name" target)))
          (unless dry-run
            (persist-pod-assignment store pod (gethash "name" target))))))
    (json-response (core-object "kind" "Status" "apiVersion" "v1" "metadata" (core-object)
                                "status" "Success" "code" 201)
                   201)))

(defun component-status (name)
  "Describe a control-plane component. They all run in this process, so answering shows it is healthy."
  (core-object "kind" "ComponentStatus" "apiVersion" "v1"
               "metadata" (core-object "name" name)
               "conditions" (vector (core-object "type" "Healthy" "status" "True" "message" "ok"))))

(defparameter +component-status-names+ '("controller-manager" "etcd-0" "scheduler")
  "The components upstream reports, which clients look for by name.")

(defun component-status-route (path)
  "Recognize the componentstatuses collection and items, returning the name if any and T."
  (let ((prefix "/api/v1/componentstatuses"))
    (cond ((equal path prefix) (values nil t))
          ((uiop:string-prefix-p (concatenate 'string prefix "/") path)
           (values (subseq path (1+ (length prefix))) t)))))

(defun component-status-response (name method)
  "Serve componentstatuses, which can only be read."
  (unless (member method '(:get :head))
    (core-resource-error 405 "MethodNotAllowed" "componentstatuses are read-only"))
  (cond
    ((null name)
     (json-response (core-object "kind" "ComponentStatusList" "apiVersion" "v1" "metadata" (core-object)
                                 "items" (map 'vector #'component-status +component-status-names+))))
    ((member name +component-status-names+ :test #'equal) (json-response (component-status name)))
    (t (core-resource-error 404 "NotFound" "componentstatuses ~S not found" name))))
