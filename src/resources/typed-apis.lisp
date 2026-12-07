;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Serve the API objects whose consumers are other API clients: Leases, flow
;;;; control, dynamic resource allocation, storage version migrations and
;;;; admission policies.
;;;; They share the durable store, so this file holds what differs per type: its
;;;; schema, defaults, immutable fields, status subresource and finalizer lifecycle.

(in-package #:gr8s.resources)

(defparameter *typed-api-schema*
  (com.inuoe.jzon:parse (asdf:system-relative-pathname :gr8s "schema/typed-apis-v1.json"))
  "Pinned wire and structural definitions for the typed API objects and reviews.")

(defparameter *typed-api-resources*
  '(("leases" "Lease" "coordination.k8s.io/v1" t "coordination" normalize-lease-spec)
    ("prioritylevelconfigurations" "PriorityLevelConfiguration" "flowcontrol.apiserver.k8s.io/v1" nil "flowcontrol" normalize-priority-level-spec :status :generation)
    ("flowschemas" "FlowSchema" "flowcontrol.apiserver.k8s.io/v1" nil "flowcontrol" normalize-flow-schema-spec :status :generation)
    ("deviceclasses" "DeviceClass" "resource.k8s.io/v1" nil "resource" normalize-device-class-spec :generation)
    ("resourceclaims" "ResourceClaim" "resource.k8s.io/v1" t "resource" normalize-resource-claim-spec :status)
    ("resourceclaimtemplates" "ResourceClaimTemplate" "resource.k8s.io/v1" t "resource" normalize-resource-claim-spec)
    ("resourceslices" "ResourceSlice" "resource.k8s.io/v1" nil "resource" normalize-resource-slice-spec :generation)
    ;; GA in Kubernetes 1.37 (DRADeviceTaintRules, StorageVersionMigrator).
    ("devicetaintrules" "DeviceTaintRule" "resource.k8s.io/v1" nil "resource" normalize-device-taint-rule-spec :status :generation)
    ("storageversionmigrations" "StorageVersionMigration" "storagemigration.k8s.io/v1" nil "storagemigration" normalize-storage-version-migration-spec :status)
    ("validatingadmissionpolicies" "ValidatingAdmissionPolicy" "admissionregistration.k8s.io/v1" nil "admissionregistration" normalize-validating-admission-policy-spec :status :generation)
    ("validatingadmissionpolicybindings" "ValidatingAdmissionPolicyBinding" "admissionregistration.k8s.io/v1" nil "admissionregistration" normalize-validating-admission-policy-binding-spec :generation)
    ("mutatingadmissionpolicies" "MutatingAdmissionPolicy" "admissionregistration.k8s.io/v1" nil "admissionregistration" normalize-mutating-admission-policy-spec :generation)
    ("mutatingadmissionpolicybindings" "MutatingAdmissionPolicyBinding" "admissionregistration.k8s.io/v1" nil "admissionregistration" normalize-mutating-admission-policy-binding-spec :generation)
    ("apiservices" "APIService" "apiregistration.k8s.io/v1" nil "kube-aggregator" normalize-apiservice-spec :status :generation))
  "Each entry: resource, kind, version, namespaced, proto package segment, normalizer, then its traits.")

(defparameter *typed-api-groups*
  '("coordination.k8s.io" "flowcontrol.apiserver.k8s.io" "resource.k8s.io" "storagemigration.k8s.io")
  "Groups served only through this file. Admission keeps its own group document.")

(eval-when (:load-toplevel :execute)
  (dolist (entry *typed-api-resources*)
    (destructuring-bind (resource kind version namespaced &rest ignored) entry
      (declare (ignore ignored))
      (setf *stored-resource-types*
            (append (remove resource *stored-resource-types* :key #'first :test #'equal)
                    (list (list resource kind version namespaced))))))
  (dolist (section '("definitions" "messages"))
    (maphash (lambda (name value) (setf (gethash name (gethash section *podtemplate-schema*)) value))
             (gethash section *typed-api-schema*))))

(defun typed-api-resource-p (resource)
  "Return whether RESOURCE is served by this file."
  (assoc resource *typed-api-resources* :test #'equal))

(defun typed-api-trait-p (resource trait)
  "Return whether RESOURCE declares TRAIT in its table entry."
  (member trait (nthcdr 6 (typed-api-resource-p resource))))

(defun typed-api-schema-name (resource)
  "Return the pinned structural definition for a typed RESOURCE."
  (destructuring-bind (name kind version namespaced package &rest traits) (typed-api-resource-p resource)
    (declare (ignore name version namespaced traits))
    (if (equal package "kube-aggregator")
        (format nil "io.k8s.kube-aggregator.pkg.apis.apiregistration.v1.~A" kind)
        (format nil "io.k8s.api.~A.v1.~A" package kind))))

(defun typed-api-kind-p (kind)
  "Return the table entry of a typed object KIND."
  (find kind *typed-api-resources* :key #'second :test #'equal))

(defun decode-typed-api-protobuf (raw kind version)
  "Decode a typed object from its pinned wire schema."
  (let* ((package (fifth (typed-api-kind-p kind)))
         (object (template-protobuf-message
                  (if (equal package "kube-aggregator")
                      (format nil "k8s.io.kube_aggregator.pkg.apis.apiregistration.v1.~A" kind)
                      (format nil "k8s.io.api.~A.v1.~A" package kind))
                  raw))
         (metadata (core-protobuf-value (core-protobuf-fields raw) 1)))
    (setf (gethash "metadata" object) (if metadata (core-protobuf-metadata metadata) (core-object))
          (gethash "apiVersion" object) version (gethash "kind" object) kind)
    object))

(defun typed-api-default (object key value)
  "Set KEY in OBJECT to VALUE unless the client chose one."
  (multiple-value-bind (current present) (gethash key object)
    (when (or (not present) (eq current 'null))
      (setf (gethash key object) value))))

(defun typed-api-require (object key context)
  "Require a nonempty string at KEY of OBJECT."
  (let ((value (gethash key object)))
    (unless (and (stringp value) (plusp (length value)))
      (core-resource-error 422 "Invalid" "~A.~A is required" context key))
    value))

(defun typed-api-object-field (object key)
  "Return the object at KEY, creating an empty one when it is absent."
  (let ((value (gethash key object)))
    (if (hash-table-p value) value (setf (gethash key object) (core-object)))))

(defun typed-api-array (object key)
  "Return the array at KEY of OBJECT, treating an absent or null field as empty."
  (let ((value (gethash key object)))
    (if (member value '(nil null)) #() value)))

(defun default-admission-match-constraints (spec)
  "Apply the upstream defaults of a policy's matchConstraints."
  (let ((match (gethash "matchConstraints" spec)))
    (when (hash-table-p match)
      (typed-api-default match "matchPolicy" "Equivalent")
      (typed-api-object-field match "namespaceSelector")
      (typed-api-object-field match "objectSelector"))))

(defun validate-admission-policy-binding (spec actions)
  "Require a named policy and, when ACTIONS, a valid unique set of validation actions."
  (typed-api-require spec "policyName" "spec")
  (when actions
    (let ((values (typed-api-array spec "validationActions")))
      (unless (and (plusp (length values))
                   (every (lambda (value) (member value '("Deny" "Warn" "Audit") :test #'equal)) values)
                   (= (length values) (length (remove-duplicates values :test #'equal))))
        (core-resource-error 422 "Invalid" "spec.validationActions must be a unique subset of Deny, Warn and Audit"))))
  (let ((match (gethash "matchResources" spec)))
    (when (hash-table-p match) (default-admission-match-constraints (core-object "matchConstraints" match)))))

(defun validate-flow-seat-percents (object path)
  "Check a priority level's seat shares and lending, as upstream's validation does."
  (let ((shares (gethash "nominalConcurrencyShares" object))
        (lendable (gethash "lendablePercent" object))
        (borrowing (gethash "borrowingLimitPercent" object)))
    (unless (and (integerp shares) (>= shares 0))
      (core-resource-error 422 "Invalid" "~A.nominalConcurrencyShares: Invalid value: ~A: must be a non-negative integer" path shares))
    (unless (and (integerp lendable) (<= 0 lendable 100))
      (core-resource-error 422 "Invalid" "~A.lendablePercent: Invalid value: ~A: must be between 0 and 100, inclusive" path lendable))
    (unless (or (member borrowing '(nil null)) (and (integerp borrowing) (>= borrowing 0)))
      (core-resource-error 422 "Invalid" "~A.borrowingLimitPercent: Invalid value: ~A: if specified, must be a non-negative integer" path borrowing))))

(defun default-flow-priority-level (spec)
  "Validate a priority level's mode and apply the upstream Limited defaults."
  (let ((type (gethash "type" spec)))
    (unless (member type '("Limited" "Exempt") :test #'equal)
      (core-resource-error 422 "Invalid" "spec.type must be Limited or Exempt"))
    (cond
      ((equal type "Exempt")
       (when (hash-table-p (gethash "limited" spec))
         (core-resource-error 422 "Invalid" "spec.limited must be empty when spec.type is Exempt"))
       (let ((exempt (typed-api-object-field spec "exempt")))
         (typed-api-default exempt "nominalConcurrencyShares" 0)
         (typed-api-default exempt "lendablePercent" 0)
         (validate-flow-seat-percents exempt "spec.exempt")))
      ((not (hash-table-p (gethash "limited" spec)))
       (core-resource-error 422 "Invalid" "spec.limited must not be empty when spec.type is Limited"))
      (t
       (let* ((limited (gethash "limited" spec))
              (response (typed-api-object-field limited "limitResponse")))
         (typed-api-default limited "nominalConcurrencyShares" 30)
         (typed-api-default limited "lendablePercent" 0)
         (validate-flow-seat-percents limited "spec.limited")
         (unless (member (gethash "type" response) '("Queue" "Reject") :test #'equal)
           (core-resource-error 422 "Invalid" "limitResponse.type must be Queue or Reject"))
         (when (equal "Queue" (gethash "type" response))
           (let ((queuing (typed-api-object-field response "queuing")))
             (typed-api-default queuing "queues" 64)
             (typed-api-default queuing "handSize" 8)
             (typed-api-default queuing "queueLengthLimit" 50))))))))

(defun fill-required-arrays (value schema &optional (depth 0))
  "Materialize required arrays the wire form cannot represent when empty, so a protobuf and JSON write agree."
  (when (< depth 32)
    (let ((schema (resolve-template-schema schema)))
      (cond
        ((and (hash-table-p value) (equal "object" (gethash "type" schema)))
         (let ((properties (gethash "properties" schema)))
           (loop for required across (gethash "required" schema #())
                 for child = (and properties (gethash required properties))
                 when (and child (equal "array" (gethash "type" (resolve-template-schema child)))
                           (member (gethash required value) '(nil null)))
                   do (setf (gethash required value) (vector)))
           (when properties
             (maphash (lambda (key item)
                        (let ((child (gethash key properties)))
                          (when child (fill-required-arrays item child (1+ depth)))))
                      value))))
        ((and (vectorp value) (not (stringp value)) (gethash "items" schema))
         (loop for item across value do (fill-required-arrays item (gethash "items" schema) (1+ depth)))))))
  value)

(defun validate-device-taint-rule-spec (spec)
  "Check a DeviceTaintRule's taint as upstream's validation does: a label-name key,
   a label value and one of the effects a rule may set."
  (let ((taint (require-object (gethash "taint" spec) "spec.taint")))
    (unless (core-qualified-key-p (typed-api-require taint "key" "spec.taint"))
      (core-resource-error 422 "Invalid" "spec.taint.key: Invalid value: ~S: must be a label name" (gethash "key" taint)))
    (let ((value (gethash "value" taint)))
      (unless (or (member value '(nil null "") :test #'equal) (core-label-name-p value :empty t))
        (core-resource-error 422 "Invalid" "spec.taint.value: Invalid value: ~S: must be a label value" value)))
    (unless (member (gethash "effect" taint) '("None" "NoSchedule" "NoExecute") :test #'equal)
      (core-resource-error 422 "Invalid" "spec.taint.effect: Unsupported value: ~S: supported values: \"NoExecute\", \"NoSchedule\", \"None\""
                           (gethash "effect" taint)))))

(defun stamp-device-taint-time (object existing)
  "Set a DeviceTaintRule's taint.timeAdded as upstream's strategy does: on create or
   update when the client set none, and to now when an update changes the effect but
   carries the old time over."
  (let* ((taint (gethash "taint" (gethash "spec" object)))
         (old (and existing (gethash "taint" (gethash "spec" existing (core-object)))))
         (time (gethash "timeAdded" taint)))
    (when (or (member time '(nil null))
              (and (hash-table-p old)
                   (not (equal (gethash "effect" old) (gethash "effect" taint)))
                   (equal time (gethash "timeAdded" old))))
      (setf (gethash "timeAdded" taint) (current-timestamp)))))

(defun normalize-apiservice-spec (resource object)
  (declare (ignore resource))
  (validate-apiservice object))

(defun normalize-lease-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (when (hash-table-p spec)
      (let ((duration (gethash "leaseDurationSeconds" spec)) (transitions (gethash "leaseTransitions" spec)))
        (when (and (integerp duration) (<= duration 0))
          (core-resource-error 422 "Invalid" "spec.leaseDurationSeconds must be greater than 0"))
        (when (and (integerp transitions) (minusp transitions))
          (core-resource-error 422 "Invalid" "spec.leaseTransitions must be greater than or equal to 0"))))))

(defun normalize-priority-level-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (default-flow-priority-level (require-object spec "spec"))))

(defun normalize-flow-schema-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (typed-api-require (require-object (gethash "priorityLevelConfiguration" (require-object spec "spec")) "spec.priorityLevelConfiguration")
                       "name" "spec.priorityLevelConfiguration")
    (typed-api-default spec "matchingPrecedence" 1000)))

(defun normalize-device-class-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (loop for selector across (typed-api-array (require-object spec "spec") "selectors")
          do (typed-api-require (require-object (gethash "cel" selector) "selector.cel") "expression" "selector.cel"))
    ;; KEP-5004: the extended resource a class provides must be one, and not the implicit kind.
    (let ((name (gethash "extendedResourceName" spec)))
      (unless (member name '(nil null) :test #'equal)
        (unless (and (stringp name) (extended-resource-name-p name)
                     (not (uiop:string-prefix-p "deviceclass.resource.kubernetes.io/" name)))
          (core-resource-error 422 "Invalid" "spec.extendedResourceName: Invalid value: ~S: must be an extended resource name, not of the form deviceclass.resource.kubernetes.io/*" name))))))

(defparameter *resource-claim-reserved-for-max-size* 256
  "How many consumers may share one ResourceClaim, as upstream's ResourceClaimReservedForMaxSize.")

(defun validate-resource-claim-reserved-for (object)
  "Refuse a ResourceClaim status whose reservedFor is too long or names a consumer twice."
  (let ((reserved (gethash "reservedFor" (gethash "status" object (core-object)) #())))
    (when (vectorp reserved)
      (when (> (length reserved) *resource-claim-reserved-for-max-size*)
        (core-resource-error 422 "Invalid" "status.reservedFor: must have at most ~D items"
                             *resource-claim-reserved-for-max-size*))
      (let ((seen (make-hash-table :test #'equal)))
        (loop for consumer across reserved
              for uid = (and (hash-table-p consumer) (gethash "uid" consumer))
              do (when (and uid (gethash uid seen))
                   (core-resource-error 422 "Invalid" "status.reservedFor: Duplicate value: ~A" uid))
                 (when uid (setf (gethash uid seen) t)))))))

(defconstant +first-available-max-size+ 8
  "The most subrequests a firstAvailable list may hold, as upstream's FirstAvailableDeviceRequestMaxSize.")

(defun normalize-device-request-body (request path)
  "Validate and default an exactly request or a firstAvailable subrequest, as upstream does: a device
class is required, allocationMode defaults to ExactCount and count to 1, and an ExactCount request
needs a positive count while an All request takes none."
  (typed-api-require request "deviceClassName" path)
  (typed-api-default request "allocationMode" "ExactCount")
  (let ((mode (gethash "allocationMode" request)))
    (cond ((equal mode "ExactCount")
           (typed-api-default request "count" 1)
           (unless (and (integerp (gethash "count" request)) (plusp (gethash "count" request)))
             (core-resource-error 422 "Invalid" "~A.count: Invalid value: ~S: must be greater than zero"
                                  path (gethash "count" request))))
          ((equal mode "All")
           (unless (member (gethash "count" request) '(nil 0 null))
             (core-resource-error 422 "Invalid" "~A.count: Invalid value: ~S: must not be specified when allocationMode is 'All'"
                                  path (gethash "count" request))))
          (t (core-resource-error 422 "Invalid" "~A.allocationMode: Unsupported value: ~S: supported values: \"All\", \"ExactCount\""
                                  path mode)))))

(defun cidr-text-p (text)
  "Whether TEXT is an IPv4 or IPv6 address with a prefix length, such as 10.0.0.1/24."
  (let ((slash (and (stringp text) (position #\/ text))))
    (and slash
         (let ((prefix (ignore-errors (parse-integer text :start (1+ slash))))
               (address (subseq text 0 slash)))
           (and prefix
                (if (find #\: address)
                    (and (<= 0 prefix 128) (every (lambda (c) (or (digit-char-p c 16) (char= c #\:) (char= c #\.))) address))
                    (let ((parts (uiop:split-string address :separator ".")))
                      (and (<= 0 prefix 32) (= 4 (length parts))
                           (every (lambda (part) (let ((n (ignore-errors (parse-integer part))))
                                                   (and n (<= 0 n 255) (equal part (princ-to-string n)))))
                                  parts)))))))))

(defun validate-resource-claim-device-statuses (object)
  "Validate a ResourceClaim's status.devices as upstream does (KEP-4817): each entry names a device
the claim has allocated, once, and keeps within the limits on conditions, data and networkData."
  (let* ((status (gethash "status" object (core-object)))
         (entries (gethash "devices" status #()))
         (results (gethash "results" (gethash "devices" (gethash "allocation" status (core-object)) (core-object)) #()))
         (seen (make-hash-table :test #'equal)))
    (when (vectorp entries)
      (loop for entry across entries
            for index from 0
            do (flet ((invalid (control &rest arguments)
                        (apply #'core-resource-error 422 "Invalid"
                               (format nil "status.devices[~D].~A" index control) arguments)))
                 (unless (hash-table-p entry) (invalid "Invalid value: must be an object"))
                 (let ((key (list (gethash "driver" entry) (gethash "pool" entry) (gethash "device" entry)
                                  (gethash "shareID" entry))))
                   (dolist (field '("driver" "pool" "device"))
                     (unless (and (stringp (gethash field entry)) (plusp (length (gethash field entry))))
                       (invalid "~A: Required value" field)))
                   (when (gethash key seen) (invalid "Duplicate value"))
                   (setf (gethash key seen) t)
                   (unless (loop for result across (if (vectorp results) results #())
                                 thereis (and (hash-table-p result)
                                              (equal (gethash "driver" result) (first key))
                                              (equal (gethash "pool" result) (second key))
                                              (equal (gethash "device" result) (third key))
                                              (equal (gethash "shareID" result) (fourth key))))
                     (invalid "Invalid value: must be an allocated device in the claim")))
                 (let ((conditions (gethash "conditions" entry #())))
                   (when (and (vectorp conditions) (> (length conditions) 8))
                     (invalid "conditions: Too many: ~D: must have at most 8 items" (length conditions))))
                 (let ((data (gethash "data" entry)))
                   (when (and data (not (eq data 'null))
                              (> (trivial-utf-8:utf-8-byte-length (com.inuoe.jzon:stringify data)) 10240))
                     (invalid "data: Too long: may not be more than 10240 bytes")))
                 (let ((network (gethash "networkData" entry)))
                   (when (hash-table-p network)
                     (let ((name (gethash "interfaceName" network)) (ips (gethash "ips" network #()))
                           (hardware (gethash "hardwareAddress" network)))
                       (when (and (stringp name) (> (length name) 256))
                         (invalid "networkData.interfaceName: Too long: may not be more than 256 bytes"))
                       (when (and (stringp hardware) (> (length hardware) 128))
                         (invalid "networkData.hardwareAddress: Too long: may not be more than 128 bytes"))
                       (when (vectorp ips)
                         (when (> (length ips) 16)
                           (invalid "networkData.ips: Too many: ~D: must have at most 16 items" (length ips)))
                         (loop for ip across ips
                               unless (cidr-text-p ip)
                                 do (invalid "networkData.ips: Invalid value: ~S: must be a CIDR" ip)))))))))))

(defun normalize-resource-claim-spec (resource object)
  (when (equal resource "resourceclaims")
    (validate-resource-claim-reserved-for object)
    (validate-resource-claim-device-statuses object))
  (let ((spec (gethash "spec" object)))
    (let* ((claim (if (equal resource "resourceclaims") spec (gethash "spec" (require-object spec "spec"))))
           (devices (gethash "devices" (or claim (core-object)))))
      (when (hash-table-p devices)
        (let ((seen nil))
          (loop for request across (typed-api-array devices "requests")
                for name = (gethash "name" request)
                do (unless (dns-label-p name)
                     (core-resource-error 422 "Invalid" "Device request name must be a DNS label"))
                   (when (member name seen :test #'equal)
                     (core-resource-error 422 "Invalid" "Duplicate device request name ~A" name))
                   (push name seen)
                   (when (eq (hash-table-p (gethash "exactly" request))
                                     (plusp (length (typed-api-array request "firstAvailable"))))
                     (core-resource-error 422 "Invalid" "A device request needs exactly one of exactly or firstAvailable"))
                   (let ((exact (gethash "exactly" request)))
                     (when (hash-table-p exact)
                       (normalize-device-request-body exact "exactly")))
                   (let ((subrequests (typed-api-array request "firstAvailable")) (names nil))
                     (when (> (length subrequests) +first-available-max-size+)
                       (core-resource-error 422 "Invalid" "firstAvailable: Too many: ~D: must have at most ~D items"
                                            (length subrequests) +first-available-max-size+))
                     (loop for subrequest across subrequests
                           for sub-name = (and (hash-table-p subrequest) (gethash "name" subrequest))
                           do (unless (hash-table-p subrequest)
                                (core-resource-error 422 "Invalid" "firstAvailable entries must be objects"))
                              (unless (dns-label-p sub-name)
                                (core-resource-error 422 "Invalid" "firstAvailable.name: Invalid value: ~S: must be a DNS label" sub-name))
                              (when (member sub-name names :test #'equal)
                                (core-resource-error 422 "Invalid" "firstAvailable.name: Duplicate value: ~S" sub-name))
                              (push sub-name names)
                              (normalize-device-request-body subrequest "firstAvailable")))))))))

(defun normalize-resource-slice-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (let ((spec (require-object spec "spec")))
      (typed-api-require spec "driver" "spec")
      (let ((pool (require-object (gethash "pool" spec) "spec.pool")))
        (typed-api-require pool "name" "spec.pool")
        (unless (and (integerp (gethash "generation" pool)) (<= 0 (gethash "generation" pool)))
          (core-resource-error 422 "Invalid" "spec.pool.generation must be nonnegative"))
        (unless (and (integerp (gethash "resourceSliceCount" pool)) (< 0 (gethash "resourceSliceCount" pool)))
          (core-resource-error 422 "Invalid" "spec.pool.resourceSliceCount must be positive")))
      (unless (= 1 (count-if (lambda (field)
                               (let ((value (gethash field spec)))
                                 (and value (not (eq value 'null)) (not (equal value "")))))
                             '("nodeName" "nodeSelector" "allNodes" "perDeviceNodeSelection")))
        (core-resource-error 422 "Invalid" "ResourceSlice needs exactly one of nodeName, nodeSelector, allNodes or perDeviceNodeSelection")))))

(defun normalize-device-taint-rule-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (validate-device-taint-rule-spec (require-object spec "spec"))))

(defun normalize-storage-version-migration-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (let ((target (require-object (gethash "resource" (require-object spec "spec")) "spec.resource")))
      (typed-api-require target "resource" "spec.resource"))))

(defun validate-admission-policy-expression (field expression variables types)
  "Compile one policy EXPRESSION at FIELD with the CEL VARIABLES declared, as upstream's
validation does when a policy is written, refusing one that doesn't compile or whose static
type isn't among TYPES (cel type heads; :dyn always passes, as it is checked when evaluated)."
  (unless (and (stringp expression) (plusp (length (string-trim '(#\Space #\Tab #\Newline #\Return) expression))))
    (core-resource-error 422 "Invalid" "~A: Required value: expression is not specified" field))
  (handler-case
      (let ((*cel-declared-variables* variables))
        (multiple-value-bind (program type) (compile-cel-expression expression)
          (declare (ignore program))
          (unless (or (null types) (member (cel-type-head type) (cons :dyn types)))
            (cel-check-error "must evaluate to ~{~(~A~)~^ or ~}, found ~A" types (cel-type-name type)))))
    (cel-compile-error (failure)
      (core-resource-error 422 "Invalid" "~A: Invalid value: ~S: compilation failed: ~A" field expression failure))))

(defun validate-admission-policy-expressions (spec)
  "Compile a ValidatingAdmissionPolicy SPEC's expressions as upstream does on write: matchConditions,
variables, validations and their messageExpressions, and auditAnnotations' valueExpressions;
params are declared only with a paramKind."
  (let* ((params (hash-table-p (gethash "paramKind" spec)))
         (variables (append '("object" "oldObject" "request" "namespaceObject" "variables" "authorizer")
                            (and params '("params"))))
         (message-variables (remove "authorizer" variables :test #'string=)))
    (loop for condition across (typed-api-array spec "matchConditions")
          for index from 0
          when (hash-table-p condition)
            do (validate-admission-policy-expression (format nil "spec.matchConditions[~D].expression" index)
                                                     (gethash "expression" condition) variables '(:bool)))
    (loop for variable across (typed-api-array spec "variables")
          for index from 0
          when (hash-table-p variable)
            do (validate-admission-policy-expression (format nil "spec.variables[~D].expression" index)
                                                     (gethash "expression" variable) variables nil))
    (loop for validation across (typed-api-array spec "validations")
          for index from 0
          when (hash-table-p validation)
            do (validate-admission-policy-expression (format nil "spec.validations[~D].expression" index)
                                                     (gethash "expression" validation) variables '(:bool))
               (let ((message (gethash "messageExpression" validation)))
                 (when (and (stringp message) (plusp (length message)))
                   (validate-admission-policy-expression (format nil "spec.validations[~D].messageExpression" index)
                                                         message message-variables '(:string)))))
    (loop for annotation across (typed-api-array spec "auditAnnotations")
          for index from 0
          when (hash-table-p annotation)
            do (validate-admission-policy-expression (format nil "spec.auditAnnotations[~D].valueExpression" index)
                                                     (gethash "valueExpression" annotation) variables '(:string :null)))))

(defun normalize-validating-admission-policy-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (let ((spec (require-object spec "spec")))
      (typed-api-default spec "failurePolicy" "Fail")
      (default-admission-match-constraints spec)
      (unless (hash-table-p (gethash "matchConstraints" spec))
        (core-resource-error 422 "Invalid" "spec.matchConstraints is required"))
      (loop for validation across (typed-api-array spec "validations")
            do (typed-api-require validation "expression" "validation"))
      (let ((seen nil))
        (loop for annotation across (typed-api-array spec "auditAnnotations")
              do (typed-api-require annotation "key" "auditAnnotation")
                 (typed-api-require annotation "valueExpression" "auditAnnotation")
                 (let ((key (gethash "key" annotation)))
                   (unless (and (stringp key) (core-qualified-key-p (format nil "x.example.com/~A" key)))
                     (core-resource-error 422 "Invalid" "spec.auditAnnotations.key ~S must be a qualified name" key))
                   (when (member key seen :test #'equal)
                     (core-resource-error 422 "Invalid" "spec.auditAnnotations.key: Duplicate value: ~S" key))
                   (push key seen))))
      (unless (or (plusp (length (typed-api-array spec "validations")))
                  (plusp (length (typed-api-array spec "auditAnnotations"))))
        (core-resource-error 422 "Invalid" "spec needs validations or auditAnnotations"))
      (validate-admission-policy-expressions spec))))

(defun normalize-validating-admission-policy-binding-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (validate-admission-policy-binding (require-object spec "spec") t)))

(defun normalize-mutating-admission-policy-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (let ((spec (require-object spec "spec")))
      (typed-api-default spec "failurePolicy" "Fail")
      (typed-api-default spec "reinvocationPolicy" "Never")
      (default-admission-match-constraints spec)
      (unless (member (gethash "reinvocationPolicy" spec) '("Never" "IfNeeded") :test #'equal)
        (core-resource-error 422 "Invalid" "spec.reinvocationPolicy must be Never or IfNeeded"))
      (unless (hash-table-p (gethash "matchConstraints" spec))
        (core-resource-error 422 "Invalid" "spec.matchConstraints is required"))
      (unless (plusp (length (typed-api-array spec "mutations")))
        (core-resource-error 422 "Invalid" "spec.mutations is required"))
      (loop for mutation across (gethash "mutations" spec)
            for type = (gethash "patchType" mutation)
            do (cond ((equal type "ApplyConfiguration")
                      (typed-api-require (require-object (gethash "applyConfiguration" mutation) "applyConfiguration")
                                         "expression" "applyConfiguration"))
                     ((equal type "JSONPatch")
                      (typed-api-require (require-object (gethash "jsonPatch" mutation) "jsonPatch")
                                         "expression" "jsonPatch"))
                     (t (core-resource-error 422 "Invalid" "mutation.patchType must be ApplyConfiguration or JSONPatch"))))
      (validate-mutating-admission-policy-rules spec)
      (validate-mutating-admission-policy-expressions spec))))

(defun validate-mutating-admission-policy-rules (spec)
  "Upstream's rules for a MutatingAdmissionPolicy's matchConstraints: at least one resourceRule, to
give the mutations their type, and only operations that can be mutated."
  (let ((rules (typed-api-array (gethash "matchConstraints" spec) "resourceRules")))
    (when (zerop (length rules))
      (core-resource-error 422 "Invalid" "spec.matchConstraints.resourceRules: Required value"))
    (loop for rule across rules
          do (loop for operation across (if (hash-table-p rule) (typed-api-array rule "operations") #())
                   do (unless (member operation '("*" "CONNECT" "CREATE" "UPDATE") :test #'equal)
                        (core-resource-error 422 "Invalid" "spec.matchConstraints.resourceRules.operations: Unsupported value: ~S: supported values: \"*\", \"CONNECT\", \"CREATE\", \"UPDATE\""
                                             operation))))))

(defun validate-mutating-admission-policy-expressions (spec)
  "Compile a MutatingAdmissionPolicy SPEC's matchConditions, variables and mutation expressions on
write, as upstream does: an applyConfiguration builds an Object, a jsonPatch a list of JSONPatch."
  (let ((variables (append '("object" "oldObject" "request" "namespaceObject" "variables" "authorizer")
                           (and (hash-table-p (gethash "paramKind" spec)) '("params")))))
    (loop for condition across (typed-api-array spec "matchConditions")
          for index from 0
          when (hash-table-p condition)
            do (validate-admission-policy-expression (format nil "spec.matchConditions[~D].expression" index)
                                                     (gethash "expression" condition) variables '(:bool)))
    (loop for variable across (typed-api-array spec "variables")
          for index from 0
          when (hash-table-p variable)
            do (validate-admission-policy-expression (format nil "spec.variables[~D].expression" index)
                                                     (gethash "expression" variable) variables nil))
    (loop for mutation across (typed-api-array spec "mutations")
          for index from 0
          for apply = (equal "ApplyConfiguration" (gethash "patchType" mutation))
          for field = (if apply "applyConfiguration" "jsonPatch")
          do (let ((*cel-construction-types* (list (if apply "Object" "JSONPatch"))))
               (validate-admission-policy-expression (format nil "spec.mutations[~D].~A.expression" index field)
                                                     (gethash "expression" (gethash field mutation)) variables nil)))))

(defun normalize-mutating-admission-policy-binding-spec (resource object)
  (declare (ignore resource))
  (let ((spec (gethash "spec" object)))
    (validate-admission-policy-binding (require-object spec "spec") nil)))


(defun normalize-typed-api-spec (resource object)
  "Apply the normalizer declared by RESOURCE, leaving unknown collections alone."
  (check-type object hash-table)
  (let ((normalizer (sixth (typed-api-resource-p resource))))
    (when normalizer (funcall normalizer resource object)))
  object)

(defun dra-admin-access-requested-p (resource object)
  "Return whether OBJECT requests or records DRA administrator access."
  (let* ((spec (gethash "spec" object))
         (claim-spec (if (equal resource "resourceclaimtemplates")
                         (gethash "spec" spec (core-object))
                         spec))
         (requests (gethash "requests" (gethash "devices" claim-spec (core-object)) #()))
         (results (gethash "results"
                           (gethash "devices"
                                    (gethash "allocation"
                                             (gethash "status" object (core-object))
                                             (core-object))
                                    (core-object))
                           #())))
    (or (loop for request across requests
              thereis (gethash "adminAccess"
                               (gethash "exactly" request (core-object))))
        (loop for result across results thereis (gethash "adminAccess" result)))))

(defun validate-dra-admin-access (store resource namespace object)
  "Require NAMESPACE to opt into administrator access requested by OBJECT."
  (when (and store namespace
             (member resource '("resourceclaims" "resourceclaimtemplates")
                     :test #'equal)
             (dra-admin-access-requested-p resource object))
    (let* ((namespace-object
             (gethash (core-resource-key "namespaces" nil namespace)
                      (pod-store-resources store)))
           (labels (and namespace-object
                        (gethash "labels" (gethash "metadata" namespace-object)))))
      (unless (and labels
                   (equal "true"
                          (gethash "resource.kubernetes.io/admin-access" labels)))
        (core-resource-error
         422 "Invalid"
         "DRA admin access is not enabled in namespace ~A" namespace)))))

(defun resource-claim-node-name (status)
  "The node a claim's allocation names alone, as upstream's nodeNameFromAllocation reads it."
  (let* ((allocation (and (hash-table-p status) (gethash "allocation" status)))
         (selector (and (hash-table-p allocation) (gethash "nodeSelector" allocation)))
         (terms (and (hash-table-p selector) (gethash "nodeSelectorTerms" selector #()))))
    (when (and (vectorp terms) (= 1 (length terms)))
      (let ((fields (gethash "matchFields" (aref terms 0) #()))
            (expressions (gethash "matchExpressions" (aref terms 0) #())))
        (when (and (vectorp fields) (= 1 (length fields)) (zerop (length expressions)))
          (let ((field (aref fields 0)))
            (when (and (equal "metadata.name" (gethash "key" field)) (equal "In" (gethash "operator" field))
                       (= 1 (length (gethash "values" field #()))))
              (aref (gethash "values" field) 0))))))))

(defun resource-claim-modified-drivers (old new)
  "The drivers whose status.devices entries differ between statuses OLD and NEW, as upstream's
getModifiedDrivers keys them: driver, pool, device and share ID."
  (flet ((entries (status)
           (let ((table (make-hash-table :test #'equal)))
             (loop for entry across (and (hash-table-p status) (gethash "devices" status #()))
                   do (setf (gethash (list (gethash "driver" entry) (gethash "pool" entry)
                                           (gethash "device" entry) (gethash "shareID" entry))
                                     table)
                            entry))
             table)))
    (let ((before (entries old)) (after (entries new)) (drivers '()))
      (maphash (lambda (key entry)
                 (let ((previous (gethash key before)))
                   (unless (and previous (core-json-equal-p previous entry)) (pushnew (first key) drivers :test #'equal))
                   (remhash key before)))
               after)
      (maphash (lambda (key entry) (declare (ignore entry)) (pushnew (first key) drivers :test #'equal)) before)
      (sort drivers #'string<))))

(defun authorize-resource-claim-status-write (store namespace existing object)
  "Refuse a ResourceClaim status write its writer may not make, as upstream's strategy does with
DRAResourceClaimGranularStatusAuthorization (on by default): a changed allocation or reservedFor
needs resourceclaims/binding, and changed status.devices entries of an allocated claim need
resourceclaims/driver named for each driver, with the verb associated-node: when a service
account bound to the allocated node writes it, else arbitrary-node:."
  (let* ((identity (request-api-identity))
         (verb (if (and (boundp 'hunchentoot:*request*) hunchentoot:*request*
                        (eq :patch (hunchentoot:request-method hunchentoot:*request*)))
                   "patch" "update"))
         (old (gethash "status" existing (core-object)))
         (new (gethash "status" object (core-object))))
    (unless (and (core-json-equal-p (gethash "allocation" old) (gethash "allocation" new))
                 (core-json-equal-p (gethash "reservedFor" old) (gethash "reservedFor" new)))
      (unless (service-account-authorized-p store identity verb "resource.k8s.io" "resourceclaims/binding" nil nil)
        (core-resource-error 422 "Invalid" "status.allocation: Forbidden: changing status.allocation or status.reservedFor requires resource=\"resourceclaims/binding\", verb=\"~A\" permission" verb)))
    (when (hash-table-p (gethash "allocation" new))
      (let* ((node (resource-claim-node-name new))
             (extra (typecase identity
                      (api-service-account-identity (api-service-account-identity-extra identity))))
             (associated (and node (hash-table-p extra)
                              (let ((names (gethash "authentication.kubernetes.io/node-name" extra)))
                                (and (vectorp names) (= 1 (length names)) (equal node (aref names 0))))))
             (verbs (if associated
                        (list (concatenate 'string "associated-node:" verb) (concatenate 'string "arbitrary-node:" verb))
                        (list (concatenate 'string "arbitrary-node:" verb)))))
        (dolist (driver (resource-claim-modified-drivers old new))
          (unless (some (lambda (candidate)
                          (service-account-authorized-p store identity candidate "resource.k8s.io" "resourceclaims/driver"
                                                        driver namespace))
                        verbs)
            (core-resource-error 422 "Invalid" "status.devices: Forbidden: changing status.devices requires resource=\"resourceclaims/driver\", verb=\"[~{~A~^ ~}]\" permission for driver ~S"
                                 verbs driver)))))))

(defun node-restrict-resource-slice (operation slice)
  "Refuse, as upstream's NodeRestriction admission does, a node's create or delete of a
ResourceSlice that doesn't name it."
  (let ((node (and *authenticated-api-identity* (node-identity-name *authenticated-api-identity*))))
    (when (and node (not (equal node (table-get slice "spec" "nodeName"))))
      (core-resource-error 403 "Forbidden" "resourceslices.resource.k8s.io ~S is forbidden: can only ~A ResourceSlice with the same NodeName as the requesting node"
                           (table-get slice "metadata" "name") operation))))

(defun typed-api-immutable-paths (resource)
  "Return the top-level fields of RESOURCE that an update may not change."
  (when (member resource '("resourceclaims" "resourceclaimtemplates" "storageversionmigrations") :test #'equal) '("spec")))

(defun validate-typed-api-update (resource before after)
  "Reject changes to fields RESOURCE fixes at creation."
  (dolist (field (typed-api-immutable-paths resource))
    (unless (core-json-equal-p (gethash field before) (gethash field after))
      (core-resource-error 422 "Invalid" "~A.~A is immutable" (core-resource-kind resource) field))))

(defun normalize-typed-api-resource (resource input namespace name store)
  "Copy, validate and default one typed object, keeping server-owned status and lifecycle fields."
  (let* ((object (copy-core-object (require-object input (core-resource-kind resource))))
         (metadata (require-object (gethash "metadata" object) "metadata"))
         (kind (core-resource-kind resource))
         (version (core-resource-api-version resource))
         (existing (and name store
                        (gethash (core-resource-key resource namespace name) (pod-store-resources store)))))
    (unless (and (equal version (gethash "apiVersion" object version))
                 (equal kind (gethash "kind" object kind)))
      (core-resource-error 400 "BadRequest" "Expected ~A ~A" version kind))
    (validate-core-metadata metadata namespace name :allow-finalizers t)
    (setf (gethash "kind" object) kind (gethash "apiVersion" object) version)
    (if namespace (setf (gethash "namespace" metadata) namespace) (remhash "namespace" metadata))
    ;; A write to the main resource keeps the stored status, so a status it carries is
    ;; dropped before validation, as upstream's strategies reset it first.
    (when (typed-api-trait-p resource :status)
      (unless *typed-api-status-write*
        (let ((status (and existing (gethash "status" existing))))
          (if status (setf (gethash "status" object) (copy-core-object status)) (remhash "status" object)))))
    (fill-required-arrays object (template-schema (typed-api-schema-name resource)))
    (validate-template-shape object (template-schema (typed-api-schema-name resource)) kind)
    (normalize-typed-api-spec resource object)
    (validate-dra-admin-access store resource namespace object)
    (when (and (equal resource "resourceslices") (not existing))
      (node-restrict-resource-slice "create" object))
    (when (and *typed-api-status-write* store existing (equal resource "resourceclaims"))
      (authorize-resource-claim-status-write store namespace existing object))
    (when (and (equal resource "devicetaintrules") (not *typed-api-status-write*))
      (stamp-device-taint-time object existing))
    (when (and (equal resource "apiservices") (not existing))
      (refuse-builtin-apiservice (gethash "name" metadata))
      (default-local-apiservice-status object))
    (remhash "deletionTimestamp" metadata)
    (remhash "generation" metadata)
    (when existing
      (let ((deleted (gethash "deletionTimestamp" (gethash "metadata" existing))))
        (when deleted (setf (gethash "deletionTimestamp" metadata) deleted))))
    (when (typed-api-trait-p resource :generation)
      (let ((before (and existing (gethash "generation" (gethash "metadata" existing)))))
        (setf (gethash "generation" metadata)
              (cond ((null before) 1)
                    ((core-json-equal-p (gethash "spec" existing) (gethash "spec" object)) before)
                    (t (1+ before))))))
    ;; Upstream's policy controller checks each generation once; here that happens with the write.
    (when (and (equal resource "validatingadmissionpolicies") store (not *typed-api-status-write*)
               (not (equal (gethash "generation" metadata)
                           (let ((status (gethash "status" object)))
                             (and (hash-table-p status) (gethash "observedGeneration" status))))))
      (setf (gethash "status" object) (admission-policy-status-after-check store object)))
    object))

(defun delete-typed-api-resource-unlocked (store resource existing dry-run)
  "Remove an object, or hold it as deleting while its finalizers remain. Caller holds the store lock."
  (when (equal resource "resourceslices") (node-restrict-resource-slice "delete" existing))
  (let* ((metadata (gethash "metadata" existing))
         (namespace (gethash "namespace" metadata))
         (key (core-resource-key resource namespace (gethash "name" metadata)))
         (resources (copy-core-resource-index store))
         (revision (1+ (pod-store-resource-revision store))))
    (if (plusp (length (typed-api-array metadata "finalizers")))
        (let* ((updated (copy-core-object existing)) (updated-metadata (gethash "metadata" updated)))
          (unless (gethash "deletionTimestamp" updated-metadata)
            (setf (gethash "deletionTimestamp" updated-metadata) (current-timestamp)
                  (gethash "resourceVersion" updated-metadata) (write-to-string revision)
                  (gethash key resources) updated)
            (unless dry-run (commit-core-resources store resources revision)))
          (copy-core-object updated))
        (progn
          (remhash key resources)
          (unless dry-run (commit-core-resources store resources revision))
          (copy-core-object existing)))))

;;; Discovery

(defun typed-api-group (group)
  "Describe the served v1 version of a typed API GROUP."
  (let ((version (format nil "~A/v1" group)))
    (core-object "apiVersion" "v1" "kind" "APIGroup" "name" group
                 "versions" (vector (core-object "groupVersion" version "version" "v1"))
                 "preferredVersion" (core-object "groupVersion" version "version" "v1"))))

(defun typed-api-groups ()
  "Describe every group served only through this file."
  (map 'vector #'typed-api-group *typed-api-groups*))

(defun typed-status-discovery (version)
  "Advertise the status subresources of the typed collections in API VERSION."
  (coerce (loop for (resource kind entry-version namespaced) in *typed-api-resources*
                when (and (equal entry-version version) (typed-api-trait-p resource :status))
                  collect (core-object "name" (concatenate 'string resource "/status") "singularName" ""
                                       "namespaced" namespaced "kind" kind
                                       "verbs" #("get" "patch" "update")))
          'vector))

(defun typed-api-discovery-response (group)
  "Describe the collections and status subresources served in GROUP's v1 version."
  (let ((version (format nil "~A/v1" group)))
    (json-response (core-object "apiVersion" "v1" "kind" "APIResourceList" "groupVersion" version
                                "resources" (concatenate 'vector (stored-resource-discovery version)
                                                         (typed-status-discovery version))))))

(defun typed-api-group-route (path)
  "Return the group and whether PATH names a typed group's version document."
  (dolist (group *typed-api-groups*)
    (let ((root (concatenate 'string "/apis/" group)))
      (cond ((equal path root) (return (values group nil)))
            ((equal path (concatenate 'string root "/v1")) (return (values group t)))))))

;;; Status subresource

(defun typed-status-route (path)
  "Resolve a named typed object's status URL to its collection, namespace and name."
  (when (uiop:string-suffix-p path "/status")
    (let ((route (core-resource-route (subseq path 0 (- (length path) 7)))))
      (when (and route (third route)
                 (or (equal "namespaces" (first route))
                     ;; PodCertificateRequest is a loosely-validated stored
                     ;; resource whose status (certificateChain) the external
                     ;; signer writes via /status (KEP-4317).
                     (equal "podcertificaterequests" (first route))
                     (gateway-status-resource-p (first route))
                     (and (typed-api-resource-p (first route)) (typed-api-trait-p (first route) :status))))
        route))))

(defun typed-status-from-request (resource name namespace old method content-type input)
  "Return OLD with only the status and metadata a status write may change taken from the request."
  (let* ((requested (cond ((eq method :put) input)
                          ((equal content-type "application/json-patch+json")
                           ;; Clients see an unset status as an empty object, so patches can add into it.
                           (let ((view (copy-core-object old)))
                             (unless (hash-table-p (gethash "status" view)) (setf (gethash "status" view) (core-object)))
                             (apply-core-json-patch view input)))
                          (t (merge-json-object (copy-core-object old) (require-object input "patch")))))
         (metadata (require-object (gethash "metadata" requested) "metadata")))
    (unless (and (equal name (gethash "name" metadata))
                 (member (gethash "namespace" metadata namespace) (list namespace "") :test #'equal))
      (core-resource-error 400 "BadRequest" "~A status metadata does not match its URL" (core-resource-kind resource)))
    (setf (gethash "status" old) (copy-core-object (require-object (gethash "status" requested (core-object)) "status")))
    ;; Status writes reset only the spec, so a request's labels and annotations still apply.
    (dolist (field '("labels" "annotations"))
      (multiple-value-bind (value present) (gethash field metadata)
        (if present
            (setf (gethash field (gethash "metadata" old)) (copy-core-object value))
            (remhash field (gethash "metadata" old)))))
    (unless (member (gethash "resourceVersion" metadata) '(nil "") :test #'equal)
      (setf (gethash "resourceVersion" (gethash "metadata" old)) (gethash "resourceVersion" metadata)))
    old))

(defun dispatch-typed-status-request (store path method)
  "Read or replace only a typed object's status, never its spec."
  (destructuring-bind (resource namespace name) (typed-status-route path)
    (when (eq method :get)
      (return-from dispatch-typed-status-request
        ;; Shown in the version the URL names; PodCertificateRequest has two.
        (let ((*core-resource-view-version* (if (equal resource "podcertificaterequests")
                                                (pod-certificate-request-path-version path)
                                                *core-resource-view-version*)))
          (json-response (if (equal resource "apiservices")
                             (apiservice-by-name store name)
                             (get-core-resource store resource namespace name))))))
    (unless (member method '(:put :patch))
      (core-resource-error 405 "MethodNotAllowed" "Unsupported status method"))
    (let* ((*typed-api-status-write* t)
           ;; Field validation finds a request's schema by version: core has its own ResourceClaim.
           (*core-resource-view-version* (if (equal resource "podcertificaterequests")
                                             (pod-certificate-request-path-version path)
                                             (core-resource-api-version resource)))
           (dry-run (core-resource-dry-run-p))
           (content-type (first (uiop:split-string (or (hunchentoot:header-in* :content-type) "") :separator '(#\;))))
           (input (if (eq method :put)
                      (core-resource-request-object (core-resource-kind resource))
                      (progn
                        (unless (member content-type '("application/merge-patch+json" "application/strategic-merge-patch+json"
                                                       "application/json-patch+json" "application/apply-patch+yaml")
                                        :test #'equal)
                          (core-resource-error 415 "UnsupportedMediaType" "Unsupported status patch type"))
                        (if (equal content-type "application/apply-patch+yaml")
                            (values (parse-yaml (hunchentoot:raw-post-data :force-text t)))
                            (com.inuoe.jzon:parse (hunchentoot:raw-post-data :force-binary t)))))))
      ;; Webhooks cannot run inside the update's transaction, so settle a selected write first.
      (when (admission-active-p store (admission-attributes-for store "UPDATE" resource namespace name :subresource "status"))
        (let ((old (get-core-resource store resource namespace name)))
          (setf input (admit-subresource-write
                       store resource "status" namespace name
                       (typed-status-from-request resource name namespace (copy-core-object old) method content-type input)
                       old :dry-run dry-run)
                method :put)))
      (json-response
       (update-core-resource
        store resource namespace name
        (lambda (old) (typed-status-from-request resource name namespace old method content-type input))
        :dry-run dry-run)))))

;;; StorageVersionMigration controller

;;; gr8s keeps one stored form per resource, so there is never anything to
;;; re-encode: a migration of a served resource completes as soon as it is seen,
;;; recording the revision it covers, with the conditions upstream's
;;; storage-version-migrator controller writes. A resource that is not served
;;; fails once upstream's one-minute grace for discovery to catch up has passed.

(defparameter +storage-version-migration-grace-seconds+ 60
  "How long a migration of an unknown resource waits before it fails, as upstream.")

(defun storage-version-migration-target-objects (store group resource)
  "Return the objects of GROUP/RESOURCE, or :UNKNOWN when it is not served."
  (cond
    ((and (equal group "") (equal resource "pods")) (list-pods store))
    ((and (equal group "") (equal resource "nodes")) (list-nodes store))
    (t
     (let ((type (find-if (lambda (entry)
                            (and (equal resource (first entry))
                                 (equal group (let ((slash (position #\/ (third entry))))
                                                (if slash (subseq (third entry) 0 slash) "")))))
                          *stored-resource-types*)))
       (cond
         (type (list-core-resources store resource))
         ((find-if (lambda (definition)
                     (let ((spec (gethash "spec" definition (core-object))))
                       (and (equal group (gethash "group" spec))
                            (equal resource (gethash "plural" (gethash "names" spec (core-object)))))))
                   (list-core-resources store "customresourcedefinitions"))
          ;; Custom resources live in the store under their definition's key.
          (let ((custom (format nil "custom:~A/~A" group resource)))
            (with-store-lock (store)
              (loop for key being the hash-keys of (pod-store-resources store)
                    when (equal (first key) custom) collect key))))
         (t :unknown))))))

(defun storage-version-migration-condition (status type)
  "Return STATUS's condition of TYPE."
  (find type (typed-api-array status "conditions") :test #'equal :key (lambda (c) (gethash "type" c))))

(defun storage-version-migration-terminal-p (object)
  "A migration whose Succeeded or Failed condition is True is finished."
  (let ((status (gethash "status" object (core-object))))
    (some (lambda (type)
            (let ((condition (storage-version-migration-condition status type)))
              (and condition (equal "True" (gethash "status" condition)))))
          '("Succeeded" "Failed"))))

(defun set-storage-version-migration-condition (status type reason message now)
  "Set condition TYPE True in STATUS, keeping its transition time when already True."
  (let* ((old (storage-version-migration-condition status type))
         (condition (core-object "type" type "status" "True" "reason" reason "message" message
                                 "lastTransitionTime"
                                 (if (and old (equal "True" (gethash "status" old)))
                                     (gethash "lastTransitionTime" old)
                                     now))))
    (setf (gethash "conditions" status)
          (concatenate 'vector
                       (remove type (typed-api-array status "conditions") :test #'equal
                                                                         :key (lambda (c) (gethash "type" c)))
                       (vector condition)))))

(defun storage-version-migration-age (object now)
  "Seconds since OBJECT was created, or NIL when its timestamp cannot be read."
  (let ((created (ignore-errors
                  (pod-deletion-time (gethash "creationTimestamp" (gethash "metadata" object))))))
    (and created (- now created))))

(defun storage-version-migration-rewrite (store group resource checkpoint)
  "Store every GROUP/RESOURCE object no newer than CHECKPOINT again, as upstream's migrator's empty
patch makes the API server do (KEP-4192): a custom resource converted to its definition's storage
version, any other object as it stands, so it is written at the current storage version and with
the current encryption. An object changed since is left, as upstream skips a conflict. Returns how
many were rewritten. Pods and Nodes have no stored versions and are left alone."
  (when (and (equal group "") (member resource '("pods" "nodes") :test #'equal))
    (return-from storage-version-migration-rewrite 0))
  (let* ((definition (find-if (lambda (definition)
                                (let ((spec (gethash "spec" definition (core-object))))
                                  (and (equal group (gethash "group" spec))
                                       (equal resource (gethash "plural" (gethash "names" spec (core-object)))))))
                              (list-core-resources store "customresourcedefinitions")))
         (key-name (if definition (crd-custom-key definition) resource))
         (storage (and definition (gethash "name" (crd-storage-version definition))))
         (checkpoint (or (ignore-errors (parse-integer checkpoint)) 0))
         ;; (key resource-version replacement), converted outside the lock: conversion may call a webhook.
         (rewrites
           (loop for (key . object) in (with-store-lock (store)
                                          (loop for key being the hash-keys of (pod-store-resources store) using (hash-value object)
                                                when (equal (first key) key-name)
                                                  collect (cons key (copy-core-object object))))
                 for version = (gethash "resourceVersion" (gethash "metadata" object))
                 when (<= (or (ignore-errors (parse-integer version)) 0) checkpoint)
                   collect (list key version
                                 (if (and storage (not (equal (gethash "apiVersion" object) (format nil "~A/~A" group storage))))
                                     (crd-object-at-version definition object storage)
                                     object)))))
    (if (null rewrites)
        0
        (with-core-write (store)
          (let ((resources (copy-core-resource-index store))
                (revision (1+ (pod-store-resource-revision store)))
                (count 0))
            (loop for (key version replacement) in rewrites
                  for current = (gethash key resources)
                  when (and current (equal version (gethash "resourceVersion" (gethash "metadata" current))))
                    do (let ((stored (copy-core-object replacement)))
                         (setf (gethash "resourceVersion" (gethash "metadata" stored)) (write-to-string revision)
                               (gethash key resources) stored)
                         (incf count)))
            (when (plusp count) (commit-core-resources store resources revision))
            count)))))

(defun reconcile-storage-version-migrations (store &key (now (get-universal-time)))
  "Complete or fail every unfinished StorageVersionMigration."
  (dolist (object (list-core-resources store "storageversionmigrations"))
    (unless (or (storage-version-migration-terminal-p object)
                (gethash "deletionTimestamp" (gethash "metadata" object)))
      (let* ((spec (gethash "resource" (gethash "spec" object (core-object)) (core-object)))
             (targets (storage-version-migration-target-objects
                       store (gethash "group" spec "") (gethash "resource" spec "")))
             (age (storage-version-migration-age object now))
             (name (gethash "name" (gethash "metadata" object)))
             (uid (gethash "uid" (gethash "metadata" object))))
        (unless (and (eq targets :unknown) age (< age +storage-version-migration-grace-seconds+))
          (handler-case
              (let* ((*typed-api-status-write* t)
                     (checkpoint (let ((value (gethash "resourceVersion" (gethash "status" object (core-object)))))
                                   (if (and (stringp value) (plusp (length value)))
                                       value
                                       (write-to-string (pod-store-resource-revision store)))))
                     (migrated (if (eq targets :unknown)
                                   0
                                   (storage-version-migration-rewrite store (gethash "group" spec "")
                                                                      (gethash "resource" spec "") checkpoint))))
                (update-core-resource
                 store "storageversionmigrations" nil name
                 (lambda (current)
                   (unless (equal uid (gethash "uid" (gethash "metadata" current)))
                     (return-from reconcile-storage-version-migrations nil))
                   (let ((status (copy-core-object (gethash "status" current (core-object))))
                         (stamp (current-timestamp now)))
                     (if (eq targets :unknown)
                         (set-storage-version-migration-condition
                          status "Failed" "StorageVersionMigrationFailed"
                          "migration encountered unhandled error: unable to obtain GVR from discovery" stamp)
                         (progn
                           (unless (plusp (length (gethash "resourceVersion" status "")))
                             (setf (gethash "resourceVersion" status) checkpoint))
                           (set-storage-version-migration-condition
                            status "Running" "MigrationRunning"
                            (if targets
                                (format nil "The migration is running, ~D objects verified migrated" migrated)
                                "The migration is running")
                            stamp)
                           (set-storage-version-migration-condition
                            status "Succeeded" "StorageVersionMigrationSucceeded" "Migration completed" stamp)))
                     (setf (gethash "status" current) status))
                   current)))
            (kubernetes-error (condition)
              (format *error-output* "gr8s StorageVersionMigration ~A: ~A~%" name
                      (kubernetes-error-message condition)))))))))
