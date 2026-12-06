;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Materialize Pod ResourceClaimTemplate references before scheduling. The
;;;; generated claim is owned by the exact Pod UID, and its name is checkpointed
;;;; in Pod status. Owner/annotation rediscovery closes the create-before-status
;;;; crash window and makes every reconciliation pass idempotent.

(in-package #:gr8s.controllers)

(defparameter +pod-resource-claim-annotation+ "resource.kubernetes.io/pod-claim-name")

(defun generated-claim-for-pod-p (claim pod reference-name)
  "Return whether CLAIM is the generated dependent for POD's REFERENCE-NAME."
  (let* ((metadata (gethash "metadata" claim))
         (annotations (gethash "annotations" metadata (core-object))))
    (and (equal reference-name (gethash +pod-resource-claim-annotation+ annotations))
         (find (pod-uid pod) (gethash "ownerReferences" metadata #())
               :test #'equal
               :key (lambda (owner)
                      (and (equal "v1" (gethash "apiVersion" owner))
                           (equal "Pod" (gethash "kind" owner))
                           (equal (pod-name pod) (gethash "name" owner))
                           (eq t (gethash "controller" owner))
                           (gethash "uid" owner)))))))

(defun pod-resource-claim-status (store pod reference-name)
  "Return POD's persisted generated-claim status for REFERENCE-NAME."
  (find reference-name
        (gethash "resourceClaimStatuses"
                 (gethash (pod-uid pod) (pod-store-pod-client-statuses store)
                          (core-object))
                 #())
        :test #'equal :key (lambda (status) (gethash "name" status))))

(defun recorded-generated-claim (store pod reference-name)
  "Return POD's recorded generated claim when it still has the expected ownership."
  (let* ((status (pod-resource-claim-status store pod reference-name))
         (name (and status (gethash "resourceClaimName" status))))
    (and name
         (handler-case
             (let ((claim (get-core-resource store "resourceclaims" (pod-namespace pod) name)))
               (and (generated-claim-for-pod-p claim pod reference-name) claim))
           (kubernetes-error (condition)
             (unless (= 404 (kubernetes-error-status-code condition)) (error condition))
             nil)))))

(defun orphaned-generated-claim (store pod reference-name)
  "Find a claim created for POD before its status mapping was checkpointed."
  (find-if (lambda (claim) (generated-claim-for-pod-p claim pod reference-name))
           (list-core-resources store "resourceclaims" (pod-namespace pod))))

(defun claim-generate-name (pod-name reference-name)
  "Build upstream's DNS-label-sized base for a generated ResourceClaim name."
  (let* ((base (format nil "~A-~A-" pod-name reference-name))
         (maximum-base-length 57))
    (if (<= (length base) maximum-base-length)
        base
        (format nil "~A-~A"
                (subseq pod-name 0
                        (floor (* (length pod-name) maximum-base-length)
                               (length base)))
                (subseq reference-name 0
                        (floor (* (length reference-name) maximum-base-length)
                               (length base)))))))

(defun create-generated-claim (store pod reference)
  "Create the ResourceClaim described by REFERENCE's template for POD."
  (let* ((reference-name (gethash "name" reference))
         (template-name (gethash "resourceClaimTemplateName" reference))
         (template (get-core-resource store "resourceclaimtemplates"
                                      (pod-namespace pod) template-name))
         (template-spec (gethash "spec" template))
         (template-metadata (gethash "metadata" template-spec (core-object)))
         (annotations (copy-core-object (gethash "annotations" template-metadata
                                                 (core-object)))))
    (setf (gethash +pod-resource-claim-annotation+ annotations) reference-name)
    (create-core-resource
     store "resourceclaims"
     (core-object
      "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
      "metadata"
      (core-object
       "generateName" (claim-generate-name (pod-name pod) reference-name)
       "labels" (copy-core-object (gethash "labels" template-metadata (core-object)))
       "annotations" annotations
       "ownerReferences"
       (vector (core-object "apiVersion" "v1" "kind" "Pod"
                            "name" (pod-name pod) "uid" (pod-uid pod)
                            "controller" t)))
      "spec" (copy-core-object (gethash "spec" template-spec)))
     (pod-namespace pod))))

(defun save-generated-claim-status (store pod reference-name claim-name)
  "Merge REFERENCE-NAME -> CLAIM-NAME into POD's durable controller status."
  (gr8s.apiserver::update-pod-client-status
   store pod
   (lambda (checkpoint)
     (let ((recorded (find reference-name
                           (gethash "resourceClaimStatuses" checkpoint #())
                           :test #'equal
                           :key (lambda (status) (gethash "name" status)))))
       (unless (and recorded
                    (equal claim-name (gethash "resourceClaimName" recorded)))
         (let ((statuses (remove reference-name
                                 (coerce (gethash "resourceClaimStatuses" checkpoint #()) 'list)
                                 :test #'equal
                                 :key (lambda (status) (gethash "name" status)))))
           (push (core-object "name" reference-name "resourceClaimName" claim-name) statuses)
           (setf (gethash "resourceClaimStatuses" checkpoint)
                 (coerce (sort statuses #'string<
                               :key (lambda (status) (gethash "name" status)))
                         'vector))
           checkpoint))))))

(defparameter +extended-resource-claim-annotation+ "resource.kubernetes.io/extended-resource-claim"
  "The annotation upstream puts on the ResourceClaim it makes for a Pod's DRA extended resources.")

(defparameter +implicit-extended-resource-prefix+ "deviceclass.resource.kubernetes.io/"
  "Every DeviceClass also provides the extended resource of this prefix and its own name.")

(defun extended-resource-device-classes (store)
  "A table from each extended resource name DeviceClasses provide to the class providing it:
spec.extendedResourceName, and implicitly deviceclass.resource.kubernetes.io/NAME. Where
several classes name one resource, the most recently created wins, as upstream picks."
  (let ((table (make-hash-table :test #'equal)) (created (make-hash-table :test #'equal)))
    (dolist (class (list-core-resources store "deviceclasses") table)
      (let* ((metadata (gethash "metadata" class)) (name (gethash "name" metadata))
             (stamp (gethash "creationTimestamp" metadata ""))
             (explicit (gethash "extendedResourceName" (gethash "spec" class (core-object)))))
        (setf (gethash (concatenate 'string +implicit-extended-resource-prefix+ name) table) name)
        (when (and (stringp explicit) (plusp (length explicit)))
          (let ((previous (gethash explicit created)))
            (when (or (null previous) (string> stamp (car previous))
                      (and (string= stamp (car previous)) (string< name (cdr previous))))
              (setf (gethash explicit table) name (gethash explicit created) (cons stamp name)))))))))

(defun node-advertised-extended-resources (store)
  "The extended resources some node advertises itself, as a device plugin's or an API write's."
  (let ((names (make-hash-table :test #'equal)))
    (dolist (node (list-nodes store) names)
      (dolist (source (list (node-record-allocatable node) (node-record-capacity node)
                            (node-record-extended-resources node)))
        (when (hash-table-p source)
          (maphash (lambda (name value) (declare (ignore value)) (setf (gethash name names) t)) source))))))

(defun pod-dra-extended-requests (store pod node)
  "POD's extended resource requests a DeviceClass provides and NODE doesn't advertise, which
DRA serves there as upstream decides per node, as (container-name request-name resource count
class) lists, named as upstream names a claim's requests: container-<container index>-request-<resource index>."
  (let* ((classes (extended-resource-device-classes store))
         (allocatable (gr8s.resources::node-allocatable-table node))
         (spec (gethash "spec" (pod-to-object pod)))
         (containers (concatenate 'list (gethash "initContainers" spec #()) (gethash "containers" spec #())))
         (requests '()))
    (loop for container in containers
          for container-index from 0
          do (let ((resources (gethash "resources" container (core-object)))
                   (names '()))
               (dolist (kind '("limits" "requests"))
                 (let ((table (gethash kind resources)))
                   (when (hash-table-p table)
                     (maphash (lambda (name value) (declare (ignore value)) (pushnew name names :test #'equal)) table))))
               (loop for name in (sort names #'string<)
                     for class = (gethash name classes)
                     when (and class (gr8s.resources::extended-resource-name-p name)
                               (not (plusp (gethash name allocatable 0))))
                       do (let* ((value (or (gethash name (gethash "limits" resources (core-object)))
                                            (gethash name (gethash "requests" resources (core-object)))))
                                 (count (ignore-errors (gr8s.kubelet::container-quantity-integer
                                                        (gr8s.kubelet::parse-container-quantity value)))))
                            (when (and count (plusp count))
                              (push (list (gethash "name" container)
                                          (format nil "container-~D-request-~D" container-index (length requests))
                                          name count class)
                                    requests))))))
    (nreverse requests)))

(defun extended-resource-claim-for-pod-p (claim pod)
  "Return whether CLAIM is the extended-resource claim made for POD."
  (let ((metadata (gethash "metadata" claim)))
    (and (equal "true" (gethash +extended-resource-claim-annotation+ (gethash "annotations" metadata (core-object))))
         (find (pod-uid pod) (gethash "ownerReferences" metadata #())
               :test #'equal :key (lambda (owner) (and (equal "Pod" (gethash "kind" owner)) (gethash "uid" owner)))))))

(defun extended-resource-claim-object (pod requests)
  "The ResourceClaim for POD's DRA extended REQUESTS (KEP-5004), as upstream's scheduler makes it:
owned by POD, annotated, one ExactCount request per container and resource for the DeviceClass
providing it. It has no name until it is created."
  (core-object
   "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
   "metadata" (core-object
               "namespace" (pod-namespace pod)
               "generateName" (format nil "~A-extended-resources-"
                                      (subseq (pod-name pod) 0 (min (length (pod-name pod)) 40)))
               "annotations" (core-object +extended-resource-claim-annotation+ "true")
               "ownerReferences" (vector (core-object "apiVersion" "v1" "kind" "Pod"
                                                      "name" (pod-name pod) "uid" (pod-uid pod)
                                                      "controller" t "blockOwnerDeletion" t)))
   "spec" (core-object
           "devices" (core-object
                      "requests" (map 'vector
                                      (lambda (request)
                                        (destructuring-bind (container name resource count class) request
                                          (declare (ignore container resource))
                                          (core-object "name" name
                                                       "exactly" (core-object "deviceClassName" class
                                                                              "allocationMode" "ExactCount"
                                                                              "count" count))))
                                      requests)))))

(defun extended-resource-claim-status (claim-name requests)
  "POD.status.extendedResourceClaimStatus for the claim CLAIM-NAME made for REQUESTS."
  (core-object "resourceClaimName" claim-name
               "requestMappings" (map 'vector
                                      (lambda (request)
                                        (destructuring-bind (container name resource count class) request
                                          (declare (ignore count class))
                                          (core-object "containerName" container "resourceName" resource
                                                       "requestName" name)))
                                      requests)))

(defun reconcile-pod-resource-claims (store pod)
  "Create and record every ResourceClaimTemplate dependent needed by POD. The claim for its DRA
extended resources is the scheduler's, made when it binds POD, as upstream's is."
  (unless (deletion-requested-p pod)
    (loop for reference across (gethash "resourceClaims" (gethash "spec" (pod-to-object pod)) #())
          for template = (gethash "resourceClaimTemplateName" reference)
          when template
            do (let* ((reference-name (gethash "name" reference))
                      (claim (or (recorded-generated-claim store pod reference-name)
                                 (orphaned-generated-claim store pod reference-name)
                                 (create-generated-claim store pod reference))))
                 (save-generated-claim-status
                  store pod reference-name (gethash "name" (gethash "metadata" claim))))))
  pod)

;;; Releasing claims, as upstream's resource claim controller does

(defun resource-claim-consumer-live-p (store namespace consumer)
  "Whether CONSUMER, a reservedFor entry, is a Pod that exists, is the same Pod, and hasn't ended."
  (or (not (equal "pods" (gethash "resource" consumer)))
      (let ((pod (handler-case (get-pod store namespace (gethash "name" consumer))
                   (kubernetes-error () nil))))
        (and pod (equal (pod-uid pod) (gethash "uid" consumer))
             (not (terminal-pod-phase-p (gethash (pod-uid pod) (pod-store-pod-observed-phases store))))))))

(defun release-finished-resource-claims (store)
  "Remove Pods that are gone or have ended from each claim's reservedFor, and deallocate a claim
no Pod holds any longer, releasing its delete protection, as upstream's controller does."
  (dolist (claim (list-core-resources store "resourceclaims"))
    (let* ((metadata (gethash "metadata" claim))
           (namespace (gethash "namespace" metadata))
           (status (gethash "status" claim))
           (reserved (and (hash-table-p status) (gethash "reservedFor" status)))
           (kept (remove-if-not (lambda (consumer) (resource-claim-consumer-live-p store namespace consumer))
                                (coerce (if (vectorp reserved) reserved #()) 'list)))
           (allocated (and (hash-table-p status) (gethash "allocation" status)))
           (protected (find +resource-claim-delete-protection+ (gethash "finalizers" metadata #()) :test #'equal)))
      (when (or (/= (length kept) (length (if (vectorp reserved) reserved #())))
                (and (null kept) (or allocated protected)))
        (handler-case
            (update-core-resource store "resourceclaims" namespace (gethash "name" metadata)
              (lambda (current)
                (unless (equal (gethash "uid" metadata) (gethash "uid" (gethash "metadata" current)))
                  (core-resource-error 409 "Conflict" "ResourceClaim identity has changed"))
                (let ((status (or (gethash "status" current) (setf (gethash "status" current) (core-object)))))
                  (if kept
                      (setf (gethash "reservedFor" status) (coerce kept 'vector))
                      (progn
                        (remhash "reservedFor" status)
                        (remhash "allocation" status)
                        (let ((current-metadata (gethash "metadata" current)))
                          (setf (gethash "finalizers" current-metadata)
                                (remove +resource-claim-delete-protection+
                                        (gethash "finalizers" current-metadata #()) :test #'equal))))))
                current))
          (kubernetes-error (condition)
            (unless (member (kubernetes-error-status-code condition) '(404 409)) (error condition))))))))

