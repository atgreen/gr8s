;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Serve HorizontalPodAutoscalers in autoscaling/v1 and v2 from one stored v2
;;;; form, and describe the built-in API versions as read-only APIServices next
;;;; to the registered ones, which api-aggregation.lisp serves. The controller is
;;;; in hpa-controller.lisp.

(in-package #:gr8s.apiserver)

(eval-when (:load-toplevel :execute)
  (setf *stored-resource-types*
        (append (remove "horizontalpodautoscalers" *stored-resource-types* :key #'first :test #'equal)
                '(("horizontalpodautoscalers" "HorizontalPodAutoscaler" "autoscaling/v2" t)))))

(defparameter +hpa-v2-spec-fields+ '("scaleTargetRef" "minReplicas" "maxReplicas" "metrics" "behavior")
  "Fields of an autoscaling/v2 spec.")

(defparameter +hpa-v1-spec-fields+ '("scaleTargetRef" "minReplicas" "maxReplicas" "targetCPUUtilizationPercentage")
  "Fields of an autoscaling/v1 spec.")

(defun hpa-resource-p (resource)
  "Recognize the stored autoscaler collection."
  (equal resource "horizontalpodautoscalers"))

(defun hpa-cpu-metric (utilization)
  "Express a v1 CPU utilization target as a v2 metric."
  (core-object "type" "Resource"
               "resource" (core-object "name" "cpu"
                                       "target" (core-object "type" "Utilization" "averageUtilization" utilization))))

(defun hpa-metric-cpu-utilization (metric)
  "Return METRIC's CPU utilization target, or NIL when it has another form."
  (let* ((resource (and (hash-table-p metric) (equal "Resource" (gethash "type" metric)) (gethash "resource" metric)))
         (target (and (hash-table-p resource) (equal "cpu" (gethash "name" resource)) (gethash "target" resource))))
    (and (hash-table-p target) (equal "Utilization" (gethash "type" target)) (gethash "averageUtilization" target))))

(defun hpa-v2-from-v1 (object)
  "Convert a v1 autoscaler's spec to its stored v2 form in place."
  (let* ((spec (gethash "spec" object)) (utilization (gethash "targetCPUUtilizationPercentage" spec)))
    (remhash "targetCPUUtilizationPercentage" spec)
    (when (integerp utilization)
      (setf (gethash "metrics" spec) (vector (hpa-cpu-metric utilization))))
    object))

(defun hpa-v1-view (object)
  "Project a stored autoscaler into autoscaling/v1, which can express only a CPU target."
  (let* ((copy (copy-core-object object)) (spec (gethash "spec" copy))
         (utilization (some #'hpa-metric-cpu-utilization (gethash "metrics" spec #()))))
    (dolist (field '("metrics" "behavior")) (remhash field spec))
    (when utilization (setf (gethash "targetCPUUtilizationPercentage" spec) utilization))
    (let* ((status (gethash "status" copy))
           (cpu (and status (find-if (lambda (metric)
                                       (let ((resource (gethash "resource" metric)))
                                         (and resource (equal "cpu" (gethash "name" resource)))))
                                     (gethash "currentMetrics" status #()))))
           (current (and cpu (gethash "averageUtilization" (gethash "current" (gethash "resource" cpu))))))
      (when status
        (dolist (field '("currentMetrics" "conditions")) (remhash field status))
        (when current (setf (gethash "currentCPUUtilizationPercentage" status) current))))
    (setf (gethash "apiVersion" copy) "autoscaling/v1")
    copy))

(defun hpa-api-view (input)
  "Project autoscalers, lists and watch envelopes into autoscaling/v1."
  (cond
    ((not (hash-table-p input)) input)
    ((equal "HorizontalPodAutoscaler" (gethash "kind" input)) (hpa-v1-view input))
    ((equal "HorizontalPodAutoscalerList" (gethash "kind" input))
     (let ((object (copy-core-object input)))
       (setf (gethash "apiVersion" object) "autoscaling/v1"
             (gethash "items" object) (map 'vector #'hpa-api-view (gethash "items" input)))
       object))
    ((gethash "object" input)
     (let ((object (copy-core-object input)))
       (setf (gethash "object" object) (hpa-api-view (gethash "object" input)))
       object))
    (t input)))

(defun hpa-replica-bound (spec field minimum)
  "Require FIELD of SPEC, when present, to be a 32-bit count of at least MINIMUM."
  (multiple-value-bind (value present) (gethash field spec)
    (when (and present (not (typep value `(integer ,minimum ,(1- (expt 2 31))))))
      (core-resource-error 422 "Invalid" "spec.~A: must be an integer of at least ~D" field minimum))
    value))

(defun validate-hpa-spec (spec)
  "Check what Kubernetes requires of an autoscaler's target and replica range."
  (let ((target (gethash "scaleTargetRef" spec)))
    (unless (hash-table-p target)
      (core-resource-error 422 "Invalid" "spec.scaleTargetRef: Required value"))
    (dolist (field '("kind" "name"))
      (unless (and (stringp (gethash field target)) (plusp (length (gethash field target))))
        (core-resource-error 422 "Invalid" "spec.scaleTargetRef.~A: Required value" field))))
  (unless (nth-value 1 (gethash "maxReplicas" spec))
    (core-resource-error 422 "Invalid" "spec.maxReplicas: Required value"))
  (let ((minimum (hpa-replica-bound spec "minReplicas" 0))
        (maximum (hpa-replica-bound spec "maxReplicas" 1)))
    (when (and (integerp minimum) (> minimum maximum))
      (core-resource-error 422 "Invalid" "spec.maxReplicas: must be greater than or equal to minReplicas")))
  ;; A negative tolerance is refused, as upstream validates behavior (KEP-4951).
  (let ((behavior (gethash "behavior" spec)))
    (when (hash-table-p behavior)
      (dolist (direction '("scaleUp" "scaleDown"))
        (let* ((rules (gethash direction behavior))
               (tolerance (and (hash-table-p rules) (gethash "tolerance" rules)))
               (number (cond ((realp tolerance) tolerance)
                             ((stringp tolerance) (ignore-errors (gr8s.resources::policy-value tolerance))))))
          (when (and tolerance (not (eq tolerance 'null)) (or (null number) (minusp number)))
            (core-resource-error 422 "Invalid" "spec.behavior.~A.tolerance: Invalid value: ~S: must be greater than or equal to 0"
                                 direction tolerance))))))
  (let ((metrics (gethash "metrics" spec)))
    (when metrics
      (unless (and (crd-array-p metrics) (every #'hash-table-p metrics))
        (core-resource-error 422 "Invalid" "spec.metrics: must be an array of objects"))
      (loop for metric across metrics for index from 0
            unless (member (gethash "type" metric) '("Object" "Pods" "Resource" "ContainerResource" "External") :test #'equal)
              do (core-resource-error 422 "Invalid" "spec.metrics[~D].type: Unsupported value" index)
            ;; As upstream's validateContainerResourceSource (KEP-1610).
            when (equal "ContainerResource" (gethash "type" metric))
              do (let ((source (gethash "containerResource" metric))
                       (path (format nil "spec.metrics[~D].containerResource" index)))
                   (unless (hash-table-p source)
                     (core-resource-error 422 "Invalid" "~A: Required value: must populate information for the given metric source" path))
                   (dolist (field '("name" "container"))
                     (let ((value (gethash field source)))
                       (unless (and (stringp value) (plusp (length value)))
                         (core-resource-error 422 "Invalid" "~A.~A: Required value: must specify a ~A"
                                              path field (if (equal field "name") "resource name" "container")))))
                   (unless (hash-table-p (gethash "target" source))
                     (core-resource-error 422 "Invalid" "~A.target: Required value" path)))))))

(defun normalize-hpa-resource (input namespace name store)
  "Validate an autoscaler in either version, store it as v2 and keep status server-owned."
  (let* ((object (copy-core-object (require-object input "HorizontalPodAutoscaler")))
         (metadata (require-object (gethash "metadata" object) "metadata"))
         (version (or *core-resource-view-version* "autoscaling/v2"))
         (v1 (equal version "autoscaling/v1"))
         (spec (require-object (gethash "spec" object) "spec"))
         (existing (and store name (gethash (core-resource-key "horizontalpodautoscalers" namespace name) (pod-store-resources store)))))
    (unless (and (equal version (gethash "apiVersion" object version))
                 (equal "HorizontalPodAutoscaler" (gethash "kind" object "HorizontalPodAutoscaler")))
      (core-resource-error 400 "BadRequest" "Expected ~A HorizontalPodAutoscaler" version))
    (validate-core-metadata metadata namespace name)
    (pod-generate-name-prefix metadata)
    (let ((unknown (loop for key being the hash-keys of spec
                         unless (member key (if v1 +hpa-v1-spec-fields+ +hpa-v2-spec-fields+) :test #'equal)
                           collect key)))
      (report-field-problems (mapcar (lambda (key) (format nil "unknown field \"spec.~A\"" key)) unknown))
      (dolist (key unknown) (remhash key spec)))
    (when v1 (hpa-v2-from-v1 object))
    (unless (nth-value 1 (gethash "minReplicas" spec)) (setf (gethash "minReplicas" spec) 1))
    (unless (gethash "metrics" spec) (setf (gethash "metrics" spec) (vector (hpa-cpu-metric 80))))
    (validate-hpa-spec spec)
    (setf (gethash "apiVersion" object) "autoscaling/v2"
          (gethash "kind" object) "HorizontalPodAutoscaler"
          (gethash "namespace" metadata) namespace
          (gethash "generation" metadata)
          (cond ((null existing) 1)
                ((crd-json-equal-p spec (gethash "spec" existing)) (gethash "generation" (gethash "metadata" existing) 1))
                (t (1+ (gethash "generation" (gethash "metadata" existing) 1)))))
    (remhash "status" object)
    (setf (gethash "status" object)
          (if existing (copy-core-object (gethash "status" existing (core-object))) (core-object "currentReplicas" 0 "desiredReplicas" 0)))
    object))

(defun autoscaling-api-group ()
  "Describe the autoscaling group, preferring v2 as Kubernetes does."
  (core-object "apiVersion" "v1" "kind" "APIGroup" "name" "autoscaling"
               "versions" (vector (core-object "groupVersion" "autoscaling/v2" "version" "v2")
                                  (core-object "groupVersion" "autoscaling/v1" "version" "v1"))
               "preferredVersion" (core-object "groupVersion" "autoscaling/v2" "version" "v2")))

(defun autoscaling-discovery-response (version)
  "Advertise the autoscaler collection and its status subresource in VERSION, v1 or v2."
  (let ((resources (concatenate 'vector (stored-resource-discovery "autoscaling/v2")
                                (vector (core-object "name" "horizontalpodautoscalers/status" "singularName" ""
                                                     "namespaced" t "kind" "HorizontalPodAutoscaler"
                                                     "verbs" #("get" "patch" "update"))))))
    (json-response (core-object "apiVersion" "v1" "kind" "APIResourceList"
                                "groupVersion" (format nil "autoscaling/~A" version)
                                "resources" resources))))

;;; Status subresource

(defun hpa-status-route (path)
  "Resolve an autoscaler's status URL in autoscaling/v1 or v2 to its view version, namespace and name."
  (let ((parts (uiop:split-string path :separator '(#\/))))
    (when (and (= 9 (length parts)) (equal (subseq parts 0 3) '("" "apis" "autoscaling"))
               (member (fourth parts) '("v1" "v2") :test #'equal)
               (equal (fifth parts) "namespaces") (dns-label-p (sixth parts))
               (equal (seventh parts) "horizontalpodautoscalers") (dns-subdomain-p (eighth parts))
               (equal (ninth parts) "status"))
      (list (concatenate 'string "autoscaling/" (fourth parts)) (sixth parts) (eighth parts)))))

(defun hpa-cpu-current-metric-p (metric)
  "Recognize the current CPU metric that autoscaling/v1 reports as a percentage."
  (let ((resource (and (hash-table-p metric) (gethash "resource" metric))))
    (and (hash-table-p resource) (equal "cpu" (gethash "name" resource)))))

(defun hpa-v2-status-from-v1 (status stored)
  "Carry a v1 STATUS write into the STORED v2 status, keeping the conditions and
   other metrics v1 cannot express, as upstream's round-trip conversion does."
  (let ((result (copy-core-object (if (hash-table-p stored) stored (core-object))))
        (cpu (gethash "currentCPUUtilizationPercentage" status)))
    (dolist (field '("observedGeneration" "lastScaleTime" "currentReplicas" "desiredReplicas"))
      (multiple-value-bind (value present) (gethash field status)
        (if present (setf (gethash field result) value) (remhash field result))))
    (let ((metrics (concatenate 'vector
                                (when (integerp cpu)
                                  (vector (core-object "type" "Resource"
                                                       "resource" (core-object "name" "cpu" "current"
                                                                               (core-object "averageUtilization" cpu)))))
                                (remove-if #'hpa-cpu-current-metric-p (gethash "currentMetrics" result #())))))
      (if (plusp (length metrics))
          (setf (gethash "currentMetrics" result) metrics)
          (remhash "currentMetrics" result)))
    result))

(defun hpa-status-request-input (view version method)
  "Read a status PUT body, or apply a supported patch to VIEW, the object as VERSION shows it."
  (if (eq method :put)
      (core-resource-request-object "HorizontalPodAutoscaler")
      (let ((content-type (request-media-type))
            (text (hunchentoot:raw-post-data :force-text t)))
        (cond ((equal content-type "application/json-patch+json")
               (let ((base (copy-core-object view)))
                 ;; Clients see an unset status as an empty object, so patches can add into it.
                 (unless (hash-table-p (gethash "status" base)) (setf (gethash "status" base) (core-object)))
                 (apply-core-json-patch base (com.inuoe.jzon:parse text))))
              ((equal content-type "application/merge-patch+json")
               (merge-json-object (copy-core-object view) (require-object (com.inuoe.jzon:parse text) "patch")))
              ((equal content-type "application/strategic-merge-patch+json")
               (template-strategic-merge (copy-core-object view) (require-object (com.inuoe.jzon:parse text) "patch")
                                         (template-schema (format nil "io.k8s.api.~A.HorizontalPodAutoscaler"
                                                                  (substitute #\. #\/ version)))))
              ((equal content-type "application/apply-patch+yaml")
               (merge-json-object (copy-core-object view) (require-object (parse-yaml text) "patch")))
              (t (core-resource-error 415 "UnsupportedMediaType" "Unsupported status patch type"))))))

(defun dispatch-hpa-status-request (store path method)
  "Read or replace only an autoscaler's status, in either served version, never its spec."
  (destructuring-bind (version namespace name) (hpa-status-route path)
    (let* ((*core-resource-view-version* version)
           (v1 (equal version "autoscaling/v1"))
           (stored (get-core-resource store "horizontalpodautoscalers" namespace name)))
      (case method
        (:get (json-response stored))
        ((:put :patch)
         (let* ((dry-run (core-resource-dry-run-p))
                (view (if v1 (hpa-v1-view stored) (copy-core-object stored)))
                (input (admit-subresource-write store "horizontalpodautoscalers" "status" namespace name
                                                (hpa-status-request-input view version method) view
                                                :dry-run dry-run))
                (status (require-object (gethash "status" input (core-object)) "status")))
           (unless (and (equal version (gethash "apiVersion" input version))
                        (equal "HorizontalPodAutoscaler" (gethash "kind" input "HorizontalPodAutoscaler")))
             (core-resource-error 400 "BadRequest" "Expected ~A HorizontalPodAutoscaler" version))
           (setf (gethash "apiVersion" input) "autoscaling/v2"
                 (gethash "status" input) (if v1 (hpa-v2-status-from-v1 status (gethash "status" stored)) status))
           (json-response (workload-update-status-request store "horizontalpodautoscalers" namespace name input dry-run))))
        (t (core-resource-error 405 "MethodNotAllowed" "Unsupported status method"))))))

(defun apiservice-api-group ()
  "Describe the apiregistration.k8s.io group."
  (core-object "apiVersion" "v1" "kind" "APIGroup" "name" "apiregistration.k8s.io"
               "versions" (vector (core-object "groupVersion" "apiregistration.k8s.io/v1" "version" "v1"))
               "preferredVersion" (core-object "groupVersion" "apiregistration.k8s.io/v1" "version" "v1")))

(defun apiservice-discovery-response ()
  "Advertise APIServices and their status subresource."
  (json-response
   (core-object "apiVersion" "v1" "kind" "APIResourceList" "groupVersion" "apiregistration.k8s.io/v1"
                "resources" (concatenate
                             'vector
                             (vector (resource-discovery-entry
                                      "apiservices" "apiservice" nil "APIService"
                                      #("create" "delete" "deletecollection" "get" "list" "patch" "update" "watch")))
                             (typed-status-discovery "apiregistration.k8s.io/v1")))))

(defun local-apiservices (store)
  "Describe each API version this server serves itself as an available local APIService."
  (let* ((groups (if store
                     (gethash "groups" (api-groups-object store))
                     (builtin-api-groups)))
         (versions (cons (cons "" "v1")
                         (loop for group across groups
                               append (loop for version across (gethash "versions" group)
                                            collect (cons (gethash "name" group) (gethash "version" version)))))))
    (loop for (group . version) in versions
          for name = (if (equal group "") version (format nil "~A.~A" version group))
          unless (and store (stored-apiservice store name))
          collect (core-object "apiVersion" "apiregistration.k8s.io/v1" "kind" "APIService"
                               "metadata" (core-object "name" name)
                               "spec" (core-object "group" group "version" version
                                                   "groupPriorityMinimum" 1000 "versionPriority" 100)
                               "status" (core-object "conditions"
                                                     (vector (core-object "type" "Available" "status" "True" "reason" "Local"
                                                                          "message" "Local APIServices are always available")))))))

(defun apiservice-selection (store labels fields revision)
  "Return the selected APIServices, keyed by name, the local ones stamped with REVISION."
  (let ((label-test (core-selector-predicate labels))
        (field-test (core-selector-predicate fields :fields t :field-paths '("metadata.name")))
        (selection (make-hash-table :test #'equal)))
    (dolist (service (local-apiservices store) selection)
      (when (and (funcall label-test service) (funcall field-test service))
        (setf (gethash "resourceVersion" (gethash "metadata" service)) (write-to-string revision)
              (gethash (gethash "name" (gethash "metadata" service)) selection) service)))
    (dolist (service (stored-apiservices store) selection)
      (when (and (funcall label-test service) (funcall field-test service))
        (setf (gethash (gethash "name" (gethash "metadata" service)) selection) service)))))

(defun apiservice-list (selection revision)
  "List an APIService SELECTION in name order."
  (core-object "apiVersion" "apiregistration.k8s.io/v1" "kind" "APIServiceList"
               "metadata" (core-object "resourceVersion" (write-to-string revision))
               "items" (coerce (sort (loop for service being the hash-values of selection collect service)
                                     #'string< :key (lambda (service) (gethash "name" (gethash "metadata" service))))
                               'vector)))

(defun apiservice-watch-response (store)
  "Watch APIServices. Local ones change only when a CRD's served versions do."
  (let ((known nil))
    (flet ((changes-after (revision)
             (multiple-value-bind (definitions watermark)
                 (template-watch-events store nil "" "" revision :resource "customresourcedefinitions")
               (multiple-value-bind (registered registered-watermark)
                   (template-watch-events store nil "" "" revision :resource "apiservices")
                 (values (or definitions registered) (max watermark registered-watermark))))))
      (podtemplate-watch-response
       store nil "apiservices"
       :page-reader
       (lambda (labels fields resource-version match)
         (declare (ignore match))
         ;; Nothing records past APIServices, so a resume across a change must relist.
         (unless (member resource-version '(nil "" "0") :test #'equal)
           (when (changes-after (parse-integer resource-version))
             (core-resource-error 410 "Expired" "APIServices changed after resourceVersion ~A" resource-version)))
         (let ((revision (pod-store-resource-revision store)))
           (setf known (apiservice-selection store labels fields revision))
           (apiservice-list known revision)))
       :event-reader
       (lambda (labels fields revision)
         (multiple-value-bind (changes watermark) (changes-after revision)
           (let ((events nil))
             (when changes
               (let ((current (apiservice-selection store labels fields watermark)))
                 (flet ((event (type service) (push (core-object "type" type "object" service) events))
                        (version-of (service) (gethash "resourceVersion" (gethash "metadata" service)))
                        (stored-p (service) (gethash "uid" (gethash "metadata" service))))
                   (maphash (lambda (name service)
                              (let ((before (gethash name known)))
                                (cond ((null before) (event "ADDED" service))
                                      ((and (stored-p service) (not (equal (version-of before) (version-of service))))
                                       (event "MODIFIED" service)))))
                            current)
                   (maphash (lambda (name service)
                              (unless (gethash name current)
                                (let ((final (copy-core-object service)))
                                  (setf (gethash "resourceVersion" (gethash "metadata" final)) (write-to-string watermark))
                                  (event "DELETED" final))))
                            known))
                 (setf known current)))
             (values events watermark))))
       :bookmark-kind "APIService" :bookmark-api-version "apiregistration.k8s.io/v1"))))

(defun apiservice-route (path)
  "Recognize the APIService collection and items, returning the name if any and T."
  (let ((prefix "/apis/apiregistration.k8s.io/v1/apiservices"))
    (cond ((equal path prefix) (values nil t))
          ((uiop:string-prefix-p (concatenate 'string prefix "/") path)
           (values (subseq path (1+ (length prefix))) t)))))

(defun builtin-apiservice-p (store name)
  "Report whether NAME is a version this server describes itself rather than a stored object."
  (and name (not (stored-apiservice store name))
       (find name (local-apiservices store) :key #'apiservice-object-name :test #'equal)))

(defun apiservice-by-name (store name)
  "Return the stored or local APIService called NAME, or signal NotFound."
  (or (stored-apiservice store name)
      (find name (local-apiservices store) :key #'apiservice-object-name :test #'equal)
      (core-resource-error 404 "NotFound" "apiservices.apiregistration.k8s.io ~S not found" name)))

(defun apiservice-response (store name method)
  "Serve reads of every APIService, and refuse writes to a version this server describes itself."
  (unless (eq method :get)
    (core-resource-error 405 "MethodNotAllowed" "Local APIService ~A describes this server and can't be changed" name))
  (cond
    (name (json-response (apiservice-by-name store name)))
    ((true-parameter-p (hunchentoot:parameter "watch")) (apiservice-watch-response store))
    (t (json-response (apiservice-list-page store (hunchentoot:parameter "labelSelector")
                                            (hunchentoot:parameter "fieldSelector")
                                            (hunchentoot:parameter "limit") (hunchentoot:parameter "continue"))))))

(defun apiservice-list-page (store labels fields limit-text continuation)
  "List the selected APIServices, a page at a time with LIMIT-TEXT and CONTINUATION as other lists
page (KEP-365): a signed token resumes after the last name, and an unselected page counts what remains.
APIServices keep no history, so a later page shows them as they are then."
  (let* ((limit (and limit-text (ignore-errors (parse-integer limit-text))))
         (token (and (plusp (length (or continuation "")))
                     (gr8s.resources::decode-template-token store continuation nil (or labels "") (or fields "") "apiservices")))
         (last-key (and token (gethash "lastKey" token)))
         (revision (if token (gethash "revision" token) (pod-store-resource-revision store))))
    (when (and limit-text (not (and limit (>= limit 0)))) (core-resource-error 400 "BadRequest" "Invalid limit"))
    (let* ((list (apiservice-list (apiservice-selection store labels fields revision) revision))
           (all (remove-if (lambda (service) (and last-key (string<= (gethash "name" (gethash "metadata" service)) last-key)))
                           (coerce (gethash "items" list) 'list)))
           (wanted (and limit (plusp limit) (gr8s.store:pod-store-template-token-key store) limit)))
      (if (and wanted (> (length all) wanted))
          (let ((page (subseq all 0 wanted)) (metadata (gethash "metadata" list)))
            (setf (gethash "continue" metadata)
                  (gr8s.resources::encode-template-token store nil (or labels "") (or fields "") revision
                                                         (gethash "name" (gethash "metadata" (car (last page))))
                                                         "apiservices"))
            (when (and (member labels '(nil "") :test #'equal) (member fields '(nil "") :test #'equal))
              (setf (gethash "remainingItemCount" metadata) (- (length all) wanted)))
            (setf (gethash "items" list) (coerce page 'vector)))
          (setf (gethash "items" list) (coerce all 'vector)))
      list)))
