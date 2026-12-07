;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Exercise the typed API objects through HTTP: discovery, defaults, immutable
;;;; fields, status isolation, finalizers, server-side apply, Namespace termination
;;;; and the authentication and authorization review endpoints.

(in-package #:gr8s/tests)
(def-suite typed-apis :in gr8s)
(in-suite typed-apis)

(defvar *typed-test-port* nil "The kernel-assigned port of the current WITH-TYPED-HTTP server.")

(defun typed-http (path &key (method :get) object (content-type "application/json") parameters)
  "Make one request to the typed API test server, returning its parsed body and code."
  (multiple-value-bind (body code)
      (drakma:http-request (format nil "http://127.0.0.1:~D~A" *typed-test-port* path)
                           :method method :content-type content-type :parameters parameters
                           :content (when object (com.inuoe.jzon:stringify object)))
    (values (com.inuoe.jzon:parse (if (stringp body) body (trivial-utf-8:utf-8-bytes-to-string body))) code)))

(defun typed-check (expected path &rest options)
  "Assert a status code, returning the response object."
  (multiple-value-bind (body code) (apply #'typed-http path options)
    (is (= expected code) "~A: ~A" path (com.inuoe.jzon:stringify body))
    body))

(defmacro with-typed-http ((store) &body body)
  "Run an API-only test against a fresh store."
  (let ((path (gensym "PATH")))
    `(with-temporary-store (,store ,path)
       (let* ((server (start-server :address "127.0.0.1" :port 0 :store ,store
                                    :runtime (make-fake-runtime)))
              (*typed-test-port* (hunchentoot:acceptor-port server)))
         (unwind-protect (progn ,path ,@body) (stop-server server))))))

(defun typed-discovery-names (path)
  "List the resource names a discovery document advertises."
  (map 'list (lambda (entry) (gethash "name" entry)) (gethash "resources" (typed-check 200 path))))

(defun typed-namespace (name)
  "Create Namespace NAME."
  (typed-check 201 "/api/v1/namespaces" :method :post
               :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name))))

(test typed-api-groups-are-discoverable
  (with-typed-http (store)
    (values store)
    (let ((groups (map 'list (lambda (group) (gethash "name" group)) (gethash "groups" (typed-check 200 "/apis")))))
      (dolist (group '("coordination.k8s.io" "flowcontrol.apiserver.k8s.io" "resource.k8s.io"
                       "storagemigration.k8s.io" "authorization.k8s.io" "authentication.k8s.io"))
        (is-true (member group groups :test #'equal))
        (is (equal group (gethash "name" (typed-check 200 (concatenate 'string "/apis/" group)))))))
    (dolist (name '("prioritylevelconfigurations" "prioritylevelconfigurations/status" "flowschemas"))
      (is-true (member name (typed-discovery-names "/apis/flowcontrol.apiserver.k8s.io/v1") :test #'equal)))
    (dolist (name '("validatingadmissionpolicies" "validatingadmissionpolicies/status" "mutatingadmissionpolicybindings"))
      (is-true (member name (typed-discovery-names "/apis/admissionregistration.k8s.io/v1") :test #'equal)))))

(test leases-support-the-api-lifecycle
  (with-typed-http (store)
    (values store)
    (typed-namespace "leases")
    (let* ((collection "/apis/coordination.k8s.io/v1/namespaces/leases/leases")
           (created (typed-check 201 collection :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "one" "labels" (gr8s.resources::core-object "drop" "true"))
                                                 "spec" (gr8s.resources::core-object "holderIdentity" "holder" "leaseDurationSeconds" 30
                                                                           "acquireTime" "0001-01-01T00:00:02.000000Z")))))
      (is (equal "Lease" (gethash "kind" created)))
      (is (equal "0001-01-01T00:00:02.000000Z" (gethash "acquireTime" (gethash "spec" created))))
      (typed-check 422 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "bad")
                                   "spec" (gr8s.resources::core-object "leaseDurationSeconds" 0)))
      (typed-check 200 (concatenate 'string collection "?labelSelector=drop=true") :method :delete)
      (typed-check 404 (concatenate 'string collection "/one"))
      (is (zerop (length (gethash "items" (typed-check 200 "/apis/coordination.k8s.io/v1/leases"))))))))

(test protobuf-timestamps-cover-go-zero-time
  (is (equal '(1 1 1 0 0 2) (multiple-value-list (gr8s.resources::protobuf-timestamp-fields -62135596798))))
  (is (equal '(1970 1 1 0 0 0) (multiple-value-list (gr8s.resources::protobuf-timestamp-fields 0))))
  (is (equal '(2024 2 29 12 30 45) (multiple-value-list (gr8s.resources::protobuf-timestamp-fields 1709209845)))))

(test priority-levels-default-and-isolate-status
  (with-typed-http (store)
    (values store)
    (let* ((collection "/apis/flowcontrol.apiserver.k8s.io/v1/prioritylevelconfigurations")
           (created (typed-check 201 collection :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "generateName" "pl-")
                                                 "spec" (gr8s.resources::core-object "type" "Limited"
                                                          "limited" (gr8s.resources::core-object "limitResponse" (gr8s.resources::core-object "type" "Reject"))))))
           (name (gethash "name" (gethash "metadata" created)))
           (item (format nil "~A/~A" collection name)))
      (is (= 30 (gethash "nominalConcurrencyShares" (gethash "limited" (gethash "spec" created)))))
      (is (= 1 (gethash "generation" (gethash "metadata" created))))
      (let ((patched (typed-check 200 item :method :patch :content-type "application/merge-patch+json"
                       :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "limited" (gr8s.resources::core-object "nominalConcurrencyShares" 4))
                                                  "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Ignored")))))))
        (is (= 2 (gethash "generation" (gethash "metadata" patched))))
        (is (null (gethash "status" patched))))
      (let ((status (typed-check 200 (concatenate 'string item "/status") :method :patch :content-type "application/merge-patch+json"
                      :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "type" "Exempt")
                                                 "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Kept")))))))
        (is (equal "Limited" (gethash "type" (gethash "spec" status))))
        (is (equal "Kept" (gethash "type" (aref (gethash "conditions" (gethash "status" status)) 0))))
        (is (= 2 (gethash "generation" (gethash "metadata" status)))))
      (typed-check 422 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "unset")
                                   "spec" (gr8s.resources::core-object "type" "Limited"))))))

(test resource-claims-keep-their-spec-immutable-and-honor-finalizers
  (with-typed-http (store)
    (values store)
    (typed-namespace "claims")
    (let* ((collection "/apis/resource.k8s.io/v1/namespaces/claims/resourceclaims")
           (request (gr8s.resources::core-object "name" "req-0" "exactly" (gr8s.resources::core-object "deviceClassName" "example")))
           (created (typed-check 201 collection :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "claim" "finalizers" #("example.com/hold"))
                                                 "spec" (gr8s.resources::core-object "devices" (gr8s.resources::core-object "requests" (vector request))))))
           (item (concatenate 'string collection "/claim")))
      (is (equal "ExactCount" (gethash "allocationMode" (gethash "exactly" (aref (gethash "requests" (gethash "devices" (gethash "spec" created))) 0)))))
      (let ((changed (gr8s.resources::copy-core-object created)))
        (setf (gethash "deviceClassName" (gethash "exactly" (aref (gethash "requests" (gethash "devices" (gethash "spec" changed))) 0))) "other")
        (typed-check 422 item :method :put :object changed))
      (typed-check 200 item :method :delete)
      (let ((held (typed-check 200 item)))
        (is-true (gethash "deletionTimestamp" (gethash "metadata" held)))
        (setf (gethash "finalizers" (gethash "metadata" held)) #())
        (typed-check 200 item :method :put :object held))
      (typed-check 404 item))))

;; KEP-4816: firstAvailable subrequests are validated and defaulted like exact requests.
(test dra-subrequests-are-validated-and-defaulted
  (with-temporary-store (store path)
    (declare (ignore path))
    (labels ((claim (&rest subrequests)
               (gr8s.resources::core-object
                "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
                "metadata" (gr8s.resources::core-object "name" "device" "namespace" "default")
                "spec" (gr8s.resources::core-object
                        "devices" (gr8s.resources::core-object
                                   "requests" (vector (gr8s.resources::core-object
                                                       "name" "gpu" "firstAvailable" (coerce subrequests 'vector)))))))
             (sub (name &rest fields)
               (apply #'gr8s.resources::core-object "name" name "deviceClassName" "accelerator" fields))
             (normalize (object)
               (gr8s.resources::normalize-typed-api-resource "resourceclaims" object "default" "device" store))
             (refused-p (object)
               (handler-case (progn (normalize object) nil) (error () t))))
      (let* ((stored (normalize (claim (sub "large") (sub "every" "allocationMode" "All"))))
             (subrequests (gethash "firstAvailable"
                                   (aref (gethash "requests" (gethash "devices" (gethash "spec" stored))) 0))))
        (is (equal "ExactCount" (gethash "allocationMode" (aref subrequests 0))))
        (is (eql 1 (gethash "count" (aref subrequests 0))))
        (is (null (gethash "count" (aref subrequests 1)))))
      (is-true (refused-p (claim (sub "Bad_Name"))))
      (is-true (refused-p (claim (sub "twin") (sub "twin"))))
      (is-true (refused-p (claim (gr8s.resources::core-object "name" "classless"))))
      (is-true (refused-p (claim (sub "zero" "count" 0))))
      (is-true (refused-p (claim (sub "all" "allocationMode" "All" "count" 2))))
      (is-true (refused-p (claim (sub "odd" "allocationMode" "Some"))))
      (is-false (refused-p (apply #'claim (loop for i below 8 collect (sub (format nil "s~D" i))))))
      (is-true (refused-p (apply #'claim (loop for i below 9 collect (sub (format nil "s~D" i)))))))))

;; KEP-4817: status.devices entries must name allocated devices and keep within upstream's limits.
(test resource-claim-device-statuses-are-validated
  (with-temporary-store (store path)
    (declare (ignore path))
    (labels ((device (&rest fields)
               (apply #'gr8s.resources::core-object "driver" "gpu.example.com" "pool" "node-a" "device" "gpu-0" fields))
             (claim (&rest entries)
               (gr8s.resources::core-object
                "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
                "metadata" (gr8s.resources::core-object "name" "device" "namespace" "default")
                "spec" (gr8s.resources::core-object "devices" (gr8s.resources::core-object "requests" #()))
                "status" (gr8s.resources::core-object
                          "allocation" (gr8s.resources::core-object
                                        "devices" (gr8s.resources::core-object
                                                   "results" (vector (gr8s.resources::core-object
                                                                      "request" "gpu" "driver" "gpu.example.com"
                                                                      "pool" "node-a" "device" "gpu-0"))))
                          "devices" (coerce entries 'vector))))
             (refused-p (object)
               (handler-case
                   (let ((gr8s.resources::*typed-api-status-write* t))
                     (gr8s.resources::normalize-typed-api-resource "resourceclaims" object "default" "device" store)
                     nil)
                 (error () t))))
      (is-false (refused-p (claim (device "networkData" (gr8s.resources::core-object
                                                         "interfaceName" "eth1" "ips" #("10.1.2.3/24" "fd00::1/64"))))))
      (is-true (refused-p (claim (device "device" "gpu-9"))))
      (is-true (refused-p (claim (device) (device))))
      (is-true (refused-p (claim (device "conditions" (coerce (loop repeat 9 collect (gr8s.resources::core-object "type" "Ready")) 'vector)))))
      (is-true (refused-p (claim (device "networkData" (gr8s.resources::core-object "ips" #("10.1.2.3"))))))
      (is-true (refused-p (claim (device "networkData" (gr8s.resources::core-object
                                                        "interfaceName" (make-string 257 :initial-element #\a)))))))))

(test dra-admin-access-requires-the-namespace-opt-in-label
  (with-temporary-store (store path)
    (declare (ignore path))
    (labels ((namespace (name &optional labels)
               (gr8s.resources::create-core-resource
                store "namespaces"
                (gr8s.resources::core-object
                 "metadata" (gr8s.resources::core-object "name" name "labels" labels))
                nil))
             (claim (name admin-access)
               (let ((exactly (gr8s.resources::core-object "deviceClassName" "example")))
                 (when admin-access
                   (setf (gethash "adminAccess" exactly) t))
                 (gr8s.resources::core-object
                  "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
                  "metadata" (gr8s.resources::core-object "name" name)
                  "spec" (gr8s.resources::core-object
                           "devices" (gr8s.resources::core-object
                                      "requests"
                                      (vector (gr8s.resources::core-object
                                               "name" "device" "exactly" exactly)))))))
             (template (name)
               (let ((claim (claim name t)))
                 (gr8s.resources::core-object
                  "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaimTemplate"
                  "metadata" (gr8s.resources::core-object "name" name)
                  "spec" (gr8s.resources::core-object
                           "metadata" (gr8s.resources::core-object)
                           "spec" (gethash "spec" claim))))))
      (namespace "ordinary")
      (namespace "admin"
                 (gr8s.resources::core-object "resource.kubernetes.io/admin-access" "true"))
      (signals gr8s.model::kubernetes-error
        (gr8s.resources::create-core-resource store "resourceclaims" (claim "refused" t)
                                    "ordinary"))
      (signals gr8s.model::kubernetes-error
        (gr8s.resources::create-core-resource store "resourceclaimtemplates"
                                    (template "template-refused") "ordinary"))
      (finishes
        (gr8s.resources::create-core-resource store "resourceclaims" (claim "allowed" t)
                                    "admin"))
      (gr8s.resources::create-core-resource store "resourceclaims" (claim "status-refused" nil)
                                  "ordinary")
      (let ((gr8s.resources::*typed-api-status-write* t))
        (signals gr8s.model::kubernetes-error
          (gr8s.resources::update-core-resource
           store "resourceclaims" "ordinary" "status-refused"
           (lambda (object)
             (setf (gethash "status" object)
                   (gr8s.resources::core-object
                    "allocation"
                    (gr8s.resources::core-object
                     "devices"
                     (gr8s.resources::core-object
                      "results"
                      (vector (gr8s.resources::core-object
                               "request" "device" "driver" "example.com"
                               "pool" "pool" "device" "one" "adminAccess" t))))))
             object)))))))

(test server-side-apply-tracks-ownership
  (with-typed-http (store)
    (values store)
    (typed-namespace "applied")
    (let* ((item "/apis/coordination.k8s.io/v1/namespaces/applied/leases/one")
           (config (lambda (&rest labels)
                     (gr8s.resources::core-object "apiVersion" "coordination.k8s.io/v1" "kind" "Lease"
                                        "metadata" (gr8s.resources::core-object "name" "one" "labels" (apply #'gr8s.resources::core-object labels))
                                        "spec" (gr8s.resources::core-object "holderIdentity" "first"))))
           (apply-type "application/apply-patch+yaml"))
      (typed-check 400 item :method :patch :content-type apply-type :object (funcall config "a" "1"))
      (let ((created (typed-check 201 item :method :patch :content-type apply-type :object (funcall config "a" "1" "b" "2")
                                  :parameters '(("fieldManager" . "first")))))
        (is (equal "first" (gethash "manager" (aref (gethash "managedFields" (gethash "metadata" created)) 0)))))
      ;; A field the manager stops applying goes away.
      (let ((updated (typed-check 200 item :method :patch :content-type apply-type :object (funcall config "a" "1")
                                  :parameters '(("fieldManager" . "first")))))
        (is (null (gethash "b" (gethash "labels" (gethash "metadata" updated))))))
      ;; Another manager conflicts on a differing value unless it forces.
      (typed-check 409 item :method :patch :content-type apply-type :object (funcall config "a" "changed")
                   :parameters '(("fieldManager" . "second")))
      (let ((forced (typed-check 200 item :method :patch :content-type apply-type :object (funcall config "a" "changed")
                                 :parameters '(("fieldManager" . "second") ("force" . "true")))))
        (is (equal "changed" (gethash "a" (gethash "labels" (gethash "metadata" forced)))))))))

(test namespaces-terminate-through-their-finalizer
  (with-typed-http (store)
    (let* ((namespace (typed-namespace "ending"))
           (reconciler (gr8s.kubelet::make-reconciler store (make-fake-runtime))))
      (is (equalp #("kubernetes") (gethash "finalizers" (gethash "spec" namespace))))
      (is (equal "Active" (gethash "phase" (gethash "status" namespace))))
      (typed-check 201 "/api/v1/namespaces/ending/configmaps" :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "kept")))
      (typed-check 200 "/api/v1/namespaces/ending" :method :delete)
      (let ((terminating (typed-check 200 "/api/v1/namespaces/ending")))
        (is (equal "Terminating" (gethash "phase" (gethash "status" terminating))))
        (is-true (gethash "deletionTimestamp" (gethash "metadata" terminating))))
      (typed-check 403 "/api/v1/namespaces/ending/configmaps" :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "refused")))
      (gr8s.resources::reconcile-namespace-deletions reconciler)
      (typed-check 404 "/api/v1/namespaces/ending/configmaps/kept")
      (typed-check 404 "/api/v1/namespaces/ending"))))

(test namespace-status-and-finalize-subresources-write-only-their-fields
  (with-typed-http (store)
    (values store)
    (typed-namespace "subresources")
    (let ((patched (typed-check 200 "/api/v1/namespaces/subresources/status" :method :patch
                     :content-type "application/merge-patch+json"
                     :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "annotations" (gr8s.resources::core-object "seen" "true"))
                                                "spec" (gr8s.resources::core-object "finalizers" #())
                                                "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "StatusPatch" "status" "True")))))))
      (is (equal "true" (gethash "seen" (gethash "annotations" (gethash "metadata" patched)))))
      (is (equalp #("kubernetes") (gethash "finalizers" (gethash "spec" patched))))
      (is (equal "StatusPatch" (gethash "type" (aref (gethash "conditions" (gethash "status" patched)) 0)))))
    (let* ((current (typed-check 200 "/api/v1/namespaces/subresources"))
           (changed (gr8s.resources::copy-core-object current)))
      (setf (gethash "finalizers" (gethash "spec" changed)) #("kubernetes" "example.com/held"))
      (is (equalp #("kubernetes" "example.com/held")
                  (gethash "finalizers" (gethash "spec" (typed-check 200 "/api/v1/namespaces/subresources/finalize" :method :put :object changed))))))
    ;; An ordinary update cannot release a finalizer.
    (let ((changed (typed-check 200 "/api/v1/namespaces/subresources")))
      (setf (gethash "finalizers" (gethash "spec" changed)) #())
      (is (= 2 (length (gethash "finalizers" (gethash "spec" (typed-check 200 "/api/v1/namespaces/subresources" :method :put :object changed)))))))))

(test subject-access-reviews-evaluate-live-rbac
  (with-typed-http (store)
    (values store)
    (typed-namespace "rbac")
    (typed-check 201 "/apis/rbac.authorization.k8s.io/v1/namespaces/rbac/roles" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "reader")
                                 "rules" (vector (gr8s.resources::core-object "apiGroups" #("") "resources" #("configmaps") "verbs" #("list")))))
    (typed-check 201 "/apis/rbac.authorization.k8s.io/v1/namespaces/rbac/rolebindings" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "reader")
                                 "roleRef" (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "Role" "name" "reader")
                                 "subjects" (vector (gr8s.resources::core-object "kind" "User" "name" "alice" "apiGroup" "rbac.authorization.k8s.io"))))
    (flet ((review (user verb)
             (gethash "allowed"
                      (gethash "status"
                               (typed-check 201 "/apis/authorization.k8s.io/v1/subjectaccessreviews" :method :post
                                 :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "user" user
                                            "resourceAttributes" (gr8s.resources::core-object "namespace" "rbac" "verb" verb "resource" "configmaps"))))))))
      (is (eq t (review "alice" "list")))
      (is (null (review "alice" "delete")))
      (is (null (review "bob" "list"))))
    (is (eq t (gethash "allowed" (gethash "status"
      (typed-check 201 "/apis/authorization.k8s.io/v1/namespaces/rbac/localsubjectaccessreviews" :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "namespace" "rbac")
                  "spec" (gr8s.resources::core-object "user" "alice"
                           "resourceAttributes" (gr8s.resources::core-object "namespace" "rbac" "verb" "list" "resource" "configmaps"))))))))
    (typed-check 422 "/apis/authorization.k8s.io/v1/namespaces/rbac/localsubjectaccessreviews" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "namespace" "rbac")
                "spec" (gr8s.resources::core-object "user" "alice"
                         "resourceAttributes" (gr8s.resources::core-object "namespace" "other" "verb" "list" "resource" "configmaps"))))
    (typed-check 422 "/apis/authorization.k8s.io/v1/subjectaccessreviews" :method :post
      :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "resourceAttributes" (gr8s.resources::core-object "verb" "list"))))))

(test subject-access-review-selectors-are-validated
  ;; KEP-4601: a review's selectors are checked as upstream checks them.
  (with-typed-http (store)
    (values store)
    (flet ((review (field-selector)
             (gr8s.resources::core-object "spec" (gr8s.resources::core-object
                                                  "user" "alice"
                                                  "resourceAttributes" (gr8s.resources::core-object
                                                                        "namespace" "default" "verb" "list" "resource" "pods"
                                                                        "fieldSelector" field-selector)))))
      (typed-check 201 "/apis/authorization.k8s.io/v1/subjectaccessreviews" :method :post
        :object (review (gr8s.resources::core-object "requirements"
                                                     (vector (gr8s.resources::core-object "key" "spec.nodeName" "operator" "In" "values" #("n1"))))))
      (dolist (bad (list (gr8s.resources::core-object "rawSelector" "spec.nodeName=n1"
                                                      "requirements" (vector (gr8s.resources::core-object "key" "a" "operator" "Exists")))
                         (gr8s.resources::core-object "requirements" (vector (gr8s.resources::core-object "key" "a" "operator" "In")))
                         (gr8s.resources::core-object "requirements" (vector (gr8s.resources::core-object "key" "a" "operator" "Exists" "values" #("x"))))
                         (gr8s.resources::core-object "requirements" (vector (gr8s.resources::core-object "key" "a" "operator" "Equals" "values" #("x"))))))
        (typed-check 422 "/apis/authorization.k8s.io/v1/subjectaccessreviews" :method :post :object (review bad))))))

(test self-subject-rules-reviews-answer-as-kubectl-asks
  (with-typed-http (store)
    ;; kubectl auth can-i --list sends the empty status that Go renders with null lists.
    (let* ((status (gethash "status"
                            (typed-check 201 "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" :method :post
                              :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "namespace" "default")
                                        "status" (gr8s.resources::core-object "resourceRules" 'null "nonResourceRules" 'null
                                                                    "incomplete" nil)))))
           (rule (aref (gethash "resourceRules" status) 0)))
      ;; The local listener is a cluster administrator, as access reviews already answer.
      (is (equalp #("*") (gethash "verbs" rule)))
      (is (equalp #("*") (gethash "resources" rule)))
      (is (equalp #("*") (gethash "nonResourceURLs" (aref (gethash "nonResourceRules" status) 0)))))
    (let ((status (gr8s.resources::self-subject-rules-status
                   store (gr8s.resources::make-api-user-identity :username "bob" :groups #("system:authenticated")) "default")))
      (is (zerop (length (gethash "resourceRules" status)))))))

(test service-account-tokens-are-signed-bound-and-reviewable
  (with-typed-http (store)
    (typed-namespace "tokens")
    (typed-check 201 "/api/v1/namespaces/tokens/serviceaccounts" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "robot")))
    (let* ((response (typed-check 201 "/api/v1/namespaces/tokens/serviceaccounts/robot/token" :method :post
                       :object (gr8s.resources::core-object "apiVersion" "authentication.k8s.io/v1" "kind" "TokenRequest" "spec" (gr8s.resources::core-object))))
           (token (gethash "token" (gethash "status" response)))
           (parts (uiop:split-string token :separator '(#\.)))
           (claims (com.inuoe.jzon:parse (trivial-utf-8:utf-8-bytes-to-string (gr8s.resources::base64url-decode (second parts)))))
           (review (lambda (value &optional audiences)
                     (let ((spec (gr8s.resources::core-object "token" value)))
                       (when audiences (setf (gethash "audiences" spec) audiences))
                       (gethash "status" (typed-check 201 "/apis/authentication.k8s.io/v1/tokenreviews" :method :post
                                                      :object (gr8s.resources::core-object "spec" spec)))))))
      (is (= 3 (length parts)))
      (is (equal "system:serviceaccount:tokens:robot" (gethash "sub" claims)))
      (is (equal gr8s.resources::+service-account-issuer+ (gethash "iss" claims)))
      (let ((status (funcall review token)))
        (is (eq t (gethash "authenticated" status)))
        (is (equal "system:serviceaccount:tokens:robot" (gethash "username" (gethash "user" status))))
        (is-true (find "system:authenticated" (gethash "groups" (gethash "user" status)) :test #'equal)))
      ;; Tampering with the payload breaks the signature.
      (let ((forged (format nil "~A.~A.~A" (first parts)
                            (gr8s.resources::base64url-encode (trivial-utf-8:string-to-utf-8-bytes
                                                     (substitute #\x #\r (com.inuoe.jzon:stringify claims))))
                            (third parts))))
        (is (null (gethash "authenticated" (funcall review forged)))))
      ;; A token only authenticates for its own audiences.
      (is (null (gethash "authenticated" (funcall review token #("somewhere-else")))))
      ;; It stops working when its account goes away, even if recreated with the same name.
      (typed-check 200 "/api/v1/namespaces/tokens/serviceaccounts/robot" :method :delete)
      (typed-check 201 "/api/v1/namespaces/tokens/serviceaccounts" :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "robot")))
      (is (null (gethash "authenticated" (funcall review token))))
      (is-true store))
    (typed-check 422 "/api/v1/namespaces/tokens/serviceaccounts/robot/token" :method :post
      :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "expirationSeconds" 5)))
    (typed-check 404 "/api/v1/namespaces/tokens/serviceaccounts/absent/token" :method :post
      :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object)))))

(test oidc-discovery-publishes-the-signing-key
  (with-typed-http (store)
    (let* ((configuration (typed-check 200 "/.well-known/openid-configuration"))
           (keys (gethash "keys" (typed-check 200 "/openid/v1/jwks")))
           (key (aref keys 0))
           (signing (gr8s.resources::load-service-account-signing-key store)))
      (is (equal gr8s.resources::+service-account-issuer+ (gethash "issuer" configuration)))
      (is (uiop:string-suffix-p (gethash "jwks_uri" configuration) "/openid/v1/jwks"))
      (is (equal "EC" (gethash "kty" key)))
      (is (equal (gr8s.resources::service-account-key-id signing) (gethash "kid" key)))
      (is (equalp (subseq (gr8s.resources::service-account-public-point signing) 1 33)
                  (gr8s.resources::base64url-decode (gethash "x" key)))))))

(test signing-key-survives-a-restart
  (with-typed-http (store)
    (let* ((key (gr8s.resources::load-service-account-signing-key store))
           (id (gr8s.resources::service-account-key-id key)))
      (setf (gr8s.store::pod-store-service-account-signing-key store) nil)
      (is (equal id (gr8s.resources::service-account-key-id (gr8s.resources::load-service-account-signing-key store)))))))

(defun typed-policy-rule (&rest resources)
  "Build a NamedRuleWithOperations for core RESOURCES on CREATE and UPDATE."
  (gr8s.resources::core-object "operations" #("CREATE" "UPDATE") "apiGroups" #("") "apiVersions" #("v1")
                     "resources" (coerce resources 'vector)))

(defun typed-policy (collection name binding-collection binding-spec &rest spec)
  "Create policy NAME in COLLECTION selecting labeled Namespaces, and its binding."
  (let ((body (apply #'gr8s.resources::core-object spec)))
    (setf (gethash "matchConstraints" body)
          (gr8s.resources::core-object "resourceRules" (vector (typed-policy-rule "configmaps"))
                             "namespaceSelector" (gr8s.resources::core-object "matchLabels" (gr8s.resources::core-object "policed" "true"))))
    (typed-check 201 (concatenate 'string "/apis/admissionregistration.k8s.io/v1/" collection) :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name) "spec" body))
    (setf (gethash "policyName" binding-spec) name)
    (typed-check 201 (concatenate 'string "/apis/admissionregistration.k8s.io/v1/" binding-collection) :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name) "spec" binding-spec))))

(defun typed-policed-namespaces ()
  "Create one Namespace policies select and one they do not."
  (typed-check 201 "/api/v1/namespaces" :method :post
    :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "policed" "labels" (gr8s.resources::core-object "policed" "true"))))
  (typed-namespace "free"))

(defun typed-configmap (name &rest data)
  "Build a ConfigMap body named NAME holding DATA."
  (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name) "data" (apply #'gr8s.resources::core-object data)))

(test validating-admission-policy-denies-selected-writes
  (with-typed-http (store)
    (values store)
    (typed-policed-namespaces)
    (typed-policy "validatingadmissionpolicies" "limit" "validatingadmissionpolicybindings"
                  (gr8s.resources::core-object "validationActions" #("Deny"))
                  "variables" (vector (gr8s.resources::core-object "name" "allowed" "expression" "object.data.mode == 'on'"))
                  "validations" (vector (gr8s.resources::core-object "expression" "variables.allowed"
                                                           "messageExpression" "'mode must be on, got ' + object.data.mode")
                                        (gr8s.resources::core-object "expression" "namespaceObject.metadata.name == 'policed'")))
    (let ((denied (typed-check 422 "/api/v1/namespaces/policed/configmaps" :method :post
                    :object (typed-configmap "off" "mode" "off"))))
      (is (equal "Invalid" (gethash "reason" denied)))
      (is-true (search "mode must be on, got off" (gethash "message" denied))))
    (typed-check 201 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "on" "mode" "on"))
    ;; An unselected Namespace is untouched, and a broken read follows failurePolicy Fail.
    (typed-check 201 "/api/v1/namespaces/free/configmaps" :method :post :object (typed-configmap "off" "mode" "off"))
    (typed-check 403 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "missing"))))

(test validating-admission-policy-reads-custom-resource-parameters
  ;; Upstream resolves paramKind through the REST mapper, so custom resources serve as
  ;; parameters, read at the version the policy names.
  (with-typed-http (store)
    (values store)
    (typed-policed-namespaces)
    (typed-check 201 "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" :method :post
      :object (crd-fixture :versions '("v1" "v2")))
    (typed-check 201 "/apis/widgets.example.test/v1/namespaces/policed/widgets" :method :post
      :object (let ((widget (crd-instance "limit")))
                (setf (gethash "count" (gethash "spec" widget)) 5)
                widget))
    (typed-policy "validatingadmissionpolicies" "bounded" "validatingadmissionpolicybindings"
                  (gr8s.resources::core-object "validationActions" #("Deny")
                                               "paramRef" (gr8s.resources::core-object "name" "limit" "parameterNotFoundAction" "Deny"))
                  "paramKind" (gr8s.resources::core-object "apiVersion" "widgets.example.test/v2" "kind" "Widget")
                  "validations" (vector (gr8s.resources::core-object
                                         "expression" "params.apiVersion == 'widgets.example.test/v2' && int(object.data.n) <= params.spec.count"
                                         "message" "n exceeds the limit")))
    (typed-check 201 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "small" "n" "3"))
    (let ((denied (typed-check 422 "/api/v1/namespaces/policed/configmaps" :method :post
                    :object (typed-configmap "large" "n" "9"))))
      (is-true (search "n exceeds the limit" (gethash "message" denied))))
    ;; Without the parameter, the binding denies as parameterNotFoundAction says.
    (typed-check 200 "/apis/widgets.example.test/v1/namespaces/policed/widgets/limit" :method :delete)
    (typed-check 403 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "after" "n" "1"))))

(test validating-admission-policy-honors-failure-policy-and-warn
  (with-typed-http (store)
    (values store)
    (typed-policed-namespaces)
    (typed-policy "validatingadmissionpolicies" "lenient" "validatingadmissionpolicybindings"
                  (gr8s.resources::core-object "validationActions" #("Deny"))
                  "failurePolicy" "Ignore"
                  "validations" (vector (gr8s.resources::core-object "expression" "object.data.absent == 'x'")))
    (typed-policy "validatingadmissionpolicies" "warning" "validatingadmissionpolicybindings"
                  (gr8s.resources::core-object "validationActions" #("Warn"))
                  "validations" (vector (gr8s.resources::core-object "expression" "false")))
    (typed-check 201 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "kept" "mode" "on"))))

(test mutating-admission-policy-applies-configurations
  (with-typed-http (store)
    (values store)
    (typed-policed-namespaces)
    (typed-policy "mutatingadmissionpolicies" "mark" "mutatingadmissionpolicybindings" (gr8s.resources::core-object)
                  "mutations" (vector (gr8s.resources::core-object
                                       "patchType" "ApplyConfiguration"
                                       "applyConfiguration" (gr8s.resources::core-object
                                                             "expression" "Object{ metadata: Object.metadata{ annotations: {'mutated-by': 'policy'} } }"))
                                      (gr8s.resources::core-object
                                       "patchType" "JSONPatch"
                                       "jsonPatch" (gr8s.resources::core-object
                                                    "expression" "[JSONPatch{op: 'add', path: '/data/seen', value: object.metadata.annotations['mutated-by']}]"))))
    (let ((mutated (typed-check 201 "/api/v1/namespaces/policed/configmaps" :method :post
                     :object (typed-configmap "first" "mode" "on"))))
      (is (equal "policy" (gethash "mutated-by" (gethash "annotations" (gethash "metadata" mutated)))))
      (is (equal "policy" (gethash "seen" (gethash "data" mutated))))
      (is (equal "on" (gethash "mode" (gethash "data" mutated)))))
    (is (null (gethash "annotations"
                       (gethash "metadata" (typed-check 201 "/api/v1/namespaces/free/configmaps" :method :post
                                             :object (typed-configmap "first" "mode" "on"))))))))

(test object-construction-stays-out-of-other-cel-environments
  (signals cl-cel::cel-compile-error (cl-cel::compile-cel-expression "Object{spec: 1}")))

(test json-patches-can-add-into-an-unset-status
  (with-typed-http (store)
    (values store)
    (typed-namespace "patched")
    (let ((collection "/apis/resource.k8s.io/v1/namespaces/patched/resourceclaims"))
      (typed-check 201 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "claim")
                  "spec" (gr8s.resources::core-object "devices" (gr8s.resources::core-object "requests"
                    (vector (gr8s.resources::core-object "name" "req-0" "exactly" (gr8s.resources::core-object "deviceClassName" "example")))))))
      (let ((patched (typed-check 200 (concatenate 'string collection "/claim/status") :method :patch
                       :content-type "application/json-patch+json"
                       :object (vector (gr8s.resources::core-object "op" "add" "path" "/status/allocation" "value" (gr8s.resources::core-object))))))
        (is-true (hash-table-p (gethash "allocation" (gethash "status" patched))))
        ;; A whole object sent to status is checked against this ResourceClaim, not core's namesake.
        (setf (gethash "reservedFor" (gethash "status" patched)) #())
        (let ((updated (typed-check 200 (concatenate 'string collection "/claim/status") :method :put :object patched)))
          (is (equal "claim" (gethash "name" (gethash "metadata" updated))))
          (is (equal "req-0" (gethash "name" (aref (gethash "requests" (gethash "devices" (gethash "spec" updated))) 0)))))))))

(test bootstrap-cluster-roles-grant-oidc-discovery-when-bound
  (with-typed-http (store)
    (gr8s.resources::ensure-system-cluster-roles store)
    (gr8s.resources::ensure-system-cluster-roles store)
    (typed-check 201 "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "discover")
                "roleRef" (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "ClusterRole"
                                             "name" "system:service-account-issuer-discovery")
                "subjects" (vector (gr8s.resources::core-object "kind" "ServiceAccount" "name" "default" "namespace" "seen"))))
    ;; KEP-2862: the kubelet API admin role grants the fine-grained kubelet subresources.
    (let* ((role (gr8s.resources::get-core-resource store "clusterroles" nil "system:kubelet-api-admin"))
           (resources (loop for rule across (gethash "rules" role)
                            append (coerce (gethash "resources" rule) 'list))))
      (dolist (resource '("nodes/pods" "nodes/configz" "nodes/healthz" "nodes/proxy"))
        (is (member resource resources :test #'equal))))
    ;; RBAC objects keep their colons on the wire as well.
    (typed-check 200 "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:service-account-issuer-discovery")
    (typed-check 400 "/apis/rbac.authorization.k8s.io/v1/clusterroles/a%25b")
    (flet ((allowed (namespace)
             (gr8s.resources::service-account-authorized-p
              store (gr8s.resources::make-api-service-account-identity :namespace namespace :name "default" :uid "uid")
              "get" nil nil nil nil "/openid/v1/jwks")))
      (is-true (allowed "seen"))
      ;; KEP-1393: by default every service account may read the issuer's keys...
      (is-true (allowed "unseen"))
      ;; ...through a binding an administrator may remove, leaving only explicit ones.
      (gr8s.resources::delete-core-resource store "clusterrolebindings" nil "system:service-account-issuer-discovery")
      (is-true (allowed "seen"))
      (is-false (allowed "unseen")))))

;; KEP-3325: SelfSubjectReview reports every identity's extra, not only a service account's.
(test user-info-reports-every-identitys-extra
  (let* ((extra (gr8s.resources::core-object "authentication.kubernetes.io/credential-id" (vector "X509SHA256=abc")))
         (user (gr8s.resources::make-api-user-identity :username "alice" :groups (vector "system:authenticated")
                                                       :extra extra))
         (bare (gr8s.resources::make-api-user-identity :username "bob" :groups (vector "system:authenticated"))))
    (is (equalp #("X509SHA256=abc")
                (gethash "authentication.kubernetes.io/credential-id"
                         (gethash "extra" (gr8s.resources::user-info-object user)))))
    (is (null (nth-value 1 (gethash "extra" (gr8s.resources::user-info-object bare)))))))

(test impersonation-names-the-identity-only-when-authorized
  (with-typed-http (store)
    (let ((admin (gr8s.resources::make-api-user-identity :username "admin" :groups (vector "system:masters")))
          (nobody (gr8s.resources::make-api-user-identity :username "nobody" :groups (vector "system:authenticated"))))
      (is (eq :allowed (if (gr8s.resources::impersonation-allowed-p store admin "users" "" "someone") :allowed :denied)))
      (is (eq :denied (if (gr8s.resources::impersonation-allowed-p store nobody "users" "" "someone") :allowed :denied)))
      (is (equal '("ns" "sa") (multiple-value-list (gr8s.resources::service-account-username-parts "system:serviceaccount:ns:sa"))))
      (is (null (gr8s.resources::service-account-username-parts "alice"))))))

(test csi-drivers-that-ask-get-a-token-per-audience
  ;; KEP-1855: a CSIDriver's tokenRequests get the Pod's tokens, delivered as upstream's JSON.
  (with-typed-http (store)
    (typed-namespace "projected")
    (typed-check 201 "/api/v1/namespaces/projected/serviceaccounts" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "robot")))
    (gr8s.resources::create-core-resource
     store "csidrivers"
     (gr8s.resources::core-object "apiVersion" "storage.k8s.io/v1" "kind" "CSIDriver"
                                  "metadata" (gr8s.resources::core-object "name" "secrets.example.test")
                                  "spec" (gr8s.resources::core-object
                                          "volumeLifecycleModes" #("Ephemeral")
                                          "tokenRequests" (vector (gr8s.resources::core-object "audience" "vault" "expirationSeconds" 3600))))
     nil)
    (let* ((pod (gr8s.store::create-pod
                 store
                 (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"holder\",\"namespace\":\"projected\"},\"spec\":{\"serviceAccountName\":\"robot\",\"containers\":[{\"name\":\"c\",\"image\":\"example\"}],\"volumes\":[{\"name\":\"s\",\"csi\":{\"driver\":\"secrets.example.test\"}}]}}")))
           (delivery (gr8s.resources::pod-projected-token-object store pod))
           (encoded (gethash (gr8s.resources::csi-token-data-key "secrets.example.test") (gethash "data" delivery)))
           (tokens (com.inuoe.jzon:parse (trivial-utf-8:utf-8-bytes-to-string (ag-grpc:base64-decode encoded))))
           (entry (gethash "vault" tokens)))
      (is (stringp (gethash "expirationTimestamp" entry)))
      (multiple-value-bind (identity audiences)
          (gr8s.resources::verify-service-account-jwt store (gethash "token" entry) '("vault"))
        (is (equal "system:serviceaccount:projected:robot" (gr8s.resources::api-identity-username identity)))
        (is (equal '("vault") audiences))))))

(test projected-tokens-are-bound-to-their-pod-and-renewed-when-due
  (with-typed-http (store)
    (typed-namespace "projected")
    (let* ((account (typed-check 201 "/api/v1/namespaces/projected/serviceaccounts" :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "robot"))))
           (pod (gr8s.store::create-pod
                 store
                 (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"holder\",\"namespace\":\"projected\"},\"spec\":{\"serviceAccountName\":\"robot\",\"containers\":[{\"name\":\"c\",\"image\":\"example\"}],\"volumes\":[{\"name\":\"v\",\"projected\":{\"sources\":[{\"serviceAccountToken\":{\"path\":\"token\",\"audience\":\"reader\",\"expirationSeconds\":3600}}]}}]}}")))
           (source (first (gr8s.resources::pod-projected-token-sources pod)))
           (delivery (gr8s.resources::pod-projected-token-object store pod))
           (encoded (gethash (gr8s.resources::projected-token-data-key source) (gethash "data" delivery)))
           (token (trivial-utf-8:utf-8-bytes-to-string (ag-grpc:base64-decode encoded))))
      (is (equal (gr8s.resources::projected-token-secret-name pod) (gethash "name" (gethash "metadata" delivery))))
      ;; The agent normalizes what it receives, so the delivery must be a valid Secret.
      (is (hash-table-p (gr8s.resources::normalize-core-resource "secrets" delivery "projected" (gr8s.resources::projected-token-secret-name pod))))
      (multiple-value-bind (identity audiences) (gr8s.resources::verify-service-account-jwt store token '("reader"))
        (is (equal "system:serviceaccount:projected:robot" (gr8s.resources::api-identity-username identity)))
        (is (equal (gethash "uid" (gethash "metadata" account)) (gr8s.resources::api-service-account-identity-uid identity)))
        (is (equal '("reader") audiences)))
      ;; Its audience is not the API's, so it cannot be used as an API credential.
      (is (null (gr8s.resources::authenticate-service-account-token store token)))
      ;; The same token is handed out until 80% of its lifetime has passed.
      (is (equal token (gr8s.resources::cached-projected-token store pod source)))
      (let ((entry (first (loop for value being the hash-values of (gr8s.store::pod-store-projected-tokens store) collect value))))
        (is (< (- 2880 10) (- (getf entry :refresh) (gr8s.resources::unix-time-now)) (+ 2880 10))))
      (loop for key being the hash-keys of (gr8s.store::pod-store-projected-tokens store) using (hash-value entry)
            do (setf (getf (gethash key (gr8s.store::pod-store-projected-tokens store)) :refresh) 0))
      (sleep 1)
      (is (not (equal token (gr8s.resources::cached-projected-token store pod source))))
      ;; Deleting the Pod revokes the token.
      (gr8s.store::remove-pod store "projected" "holder" :uid (gr8s.model::pod-uid pod))
      (is (null (gr8s.resources::verify-service-account-jwt store token '("reader"))))
      (gr8s.resources::prune-projected-tokens store)
      (is (zerop (hash-table-count (gr8s.store::pod-store-projected-tokens store)))))))

(test token-reviews-report-what-a-pod-bound-token-proves
  (with-typed-http (store)
    (typed-namespace "bound")
    (let* ((account (typed-check 201 "/api/v1/namespaces/bound/serviceaccounts" :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "robot"))))
           (token (gr8s.resources::mint-service-account-token store account :binding (list "pod" "holder" "pod-uid")
                                                    :node (list "worker" "node-uid"))))
      ;; The Pod it names does not exist, so the binding fails closed.
      (is (null (gr8s.resources::verify-service-account-jwt store token (list gr8s.resources::+service-account-issuer+))))
      ;; A token bound to a Node is valid while that Node exists (KEP-4193).
      (gr8s.controllers::register-node store (make-test-node "worker" "node-worker" "10.64.0.0/20"))
      (let* ((node-uid (gethash "uid" (gethash "metadata" (gr8s.resources::node-api-object (gr8s.controllers::get-node store "worker")))))
             (free (gr8s.resources::mint-service-account-token store account :node (list "worker" node-uid)))
             (status (gethash "status" (typed-check 201 "/apis/authentication.k8s.io/v1/tokenreviews" :method :post
                                         :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "token" free)))))
             (extra (gethash "extra" (gethash "user" status))))
        (is (uiop:string-prefix-p "JTI=" (aref (gethash "authentication.kubernetes.io/credential-id" extra) 0)))
        (is (equalp #("worker") (gethash "authentication.kubernetes.io/node-name" extra)))
        (is (equalp (vector node-uid) (gethash "authentication.kubernetes.io/node-uid" extra)))
        ;; One naming a Node that has gone, or a different Node of that name, is not.
        (is (null (gr8s.resources::verify-service-account-jwt
                   store (gr8s.resources::mint-service-account-token store account :node (list "worker" "other-uid"))
                   (list gr8s.resources::+service-account-issuer+))))
        (is (null (gr8s.resources::verify-service-account-jwt
                   store (gr8s.resources::mint-service-account-token store account :node (list "gone" ""))
                   (list gr8s.resources::+service-account-issuer+))))
        ;; TokenRequest can bind a token to a Node.
        (let ((response (typed-check 201 "/api/v1/namespaces/bound/serviceaccounts/robot/token" :method :post
                          :object (gr8s.resources::core-object
                                   "spec" (gr8s.resources::core-object
                                           "audiences" #("vault")
                                           "boundObjectRef" (gr8s.resources::core-object "kind" "Node" "apiVersion" "v1" "name" "worker"))))))
          (is (gr8s.resources::verify-service-account-jwt store (gethash "token" (gethash "status" response)) '("vault"))))))))

(test watches-without-a-resource-version-start-with-the-current-state
  (with-typed-http (store)
    (values store)
    (typed-namespace "watched")
    (typed-check 201 "/api/v1/namespaces/watched/serviceaccounts" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "seen")))
    (multiple-value-bind (stream code)
        (drakma:http-request (format nil "http://127.0.0.1:~D/api/v1/namespaces/watched/serviceaccounts" *typed-test-port*)
                             :want-stream t :parameters '(("watch" . "true") ("timeoutSeconds" . "2")))
      (unwind-protect
           (progn
             (is (= 200 code))
             (let ((event (com.inuoe.jzon:parse (read-line stream))))
               (is (equal "ADDED" (gethash "type" event)))
               (is (equal "seen" (gethash "name" (gethash "metadata" (gethash "object" event)))))))
        (close stream)))))

(test device-taint-rules-follow-the-v1-lifecycle
  ;; GA at resource.k8s.io/v1 in Kubernetes 1.37 (DRADeviceTaintRules), with a status
  ;; subresource, generation and a server-set taint.timeAdded.
  (with-typed-http (store)
    (values store)
    (is-true (member "devicetaintrules" (typed-discovery-names "/apis/resource.k8s.io/v1") :test #'equal))
    (is-true (member "devicetaintrules/status" (typed-discovery-names "/apis/resource.k8s.io/v1") :test #'equal))
    (let* ((collection "/apis/resource.k8s.io/v1/devicetaintrules")
           (item (concatenate 'string collection "/rule"))
           (created (typed-check 201 collection :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "rule" "labels" (gr8s.resources::core-object "e2e" "x"))
                                                 "spec" (gr8s.resources::core-object "taint" (gr8s.resources::core-object "key" "testing" "effect" "None")))))
           (added (gethash "timeAdded" (gethash "taint" (gethash "spec" created)))))
      (is (stringp added))
      (is (= 1 (gethash "generation" (gethash "metadata" created))))
      (typed-check 422 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "bad")
                                   "spec" (gr8s.resources::core-object "taint" (gr8s.resources::core-object "key" "testing" "effect" "PreferNoSchedule"))))
      (typed-check 422 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "bad")
                                   "spec" (gr8s.resources::core-object "taint" (gr8s.resources::core-object "key" "not a key" "effect" "None"))))
      ;; Changing the effect bumps the generation; the status is not writable here.
      (let ((patched (typed-check 200 item :method :patch :content-type "application/strategic-merge-patch+json"
                       :object (gr8s.resources::core-object "spec" (gr8s.resources::core-object "taint" (gr8s.resources::core-object "effect" "NoExecute"))
                                                  "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Ignored")))))))
        (is (= 2 (gethash "generation" (gethash "metadata" patched))))
        (is (equal "NoExecute" (gethash "effect" (gethash "taint" (gethash "spec" patched)))))
        (is (null (gethash "status" patched))))
      (let ((status (typed-check 200 (concatenate 'string item "/status") :method :patch
                      :content-type "application/strategic-merge-patch+json"
                      :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "conditions"
                                (vector (gr8s.resources::core-object "type" "Testing" "status" "True" "reason" "E2E"
                                                           "message" "m" "lastTransitionTime" "2026-01-01T00:00:00Z")))))))
        (is (equal "Testing" (gethash "type" (aref (gethash "conditions" (gethash "status" status)) 0))))
        (is (= 2 (gethash "generation" (gethash "metadata" status)))))
      (typed-check 200 (concatenate 'string collection "?labelSelector=e2e=x") :method :delete)
      (typed-check 404 item))))

(test storage-version-migrations-keep-their-spec-immutable
  ;; GA at storagemigration.k8s.io/v1 in Kubernetes 1.37 (StorageVersionMigrator).
  (with-typed-http (store)
    (values store)
    (is (equal "storagemigration.k8s.io" (gethash "name" (typed-check 200 "/apis/storagemigration.k8s.io"))))
    (is-true (member "storageversionmigrations/status"
                     (typed-discovery-names "/apis/storagemigration.k8s.io/v1") :test #'equal))
    (let* ((collection "/apis/storagemigration.k8s.io/v1/storageversionmigrations")
           (item (concatenate 'string collection "/migrate"))
           (created (typed-check 201 collection :method :post
                      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "migrate")
                                                 "spec" (gr8s.resources::core-object "resource" (gr8s.resources::core-object "group" "" "resource" "foo"))))))
      (typed-check 422 collection :method :post
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "empty")
                                   "spec" (gr8s.resources::core-object "resource" (gr8s.resources::core-object "group" "apps"))))
      (let ((changed (gr8s.resources::copy-core-object created)))
        (setf (gethash "resource" (gethash "resource" (gethash "spec" changed))) "bar")
        (typed-check 422 item :method :put :object changed))
      (let ((labelled (typed-check 200 item :method :patch :content-type "application/json-patch+json"
                        :object (vector (gr8s.resources::core-object "op" "add" "path" "/metadata/labels"
                                                           "value" (gr8s.resources::core-object "test" "test"))))))
        (is (equal "test" (gethash "test" (gethash "labels" (gethash "metadata" labelled))))))
      (let ((status (typed-check 200 (concatenate 'string item "/status") :method :patch
                      :content-type "application/merge-patch+json"
                      :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "conditions"
                                (vector (gr8s.resources::core-object "type" "TestCondition" "status" "True" "reason" "TestReason"
                                                           "message" "m" "lastTransitionTime" "2026-01-01T00:00:00Z")))))))
        (is (equal "TestCondition" (gethash "type" (aref (gethash "conditions" (gethash "status" status)) 0)))))
      (typed-check 200 item :method :delete)
      (typed-check 404 item))))

(defun svm-test-object (name group resource)
  (gr8s.resources::core-object "apiVersion" "storagemigration.k8s.io/v1" "kind" "StorageVersionMigration"
                     "metadata" (gr8s.resources::core-object "name" name)
                     "spec" (gr8s.resources::core-object "resource" (gr8s.resources::core-object "group" group "resource" resource))))

(defun svm-test-condition (store name type)
  (find type (gethash "conditions" (gethash "status" (gr8s.resources::get-core-resource store "storageversionmigrations" nil name)
                                            (gr8s.resources::core-object))
                      #())
        :test #'equal :key (lambda (c) (gethash "type" c))))

(test storage-version-migrations-complete-for-served-resources-and-fail-for-unknown-ones
  ;; Upstream's storage-version-migrator records the revision it covers, then sets
  ;; Running and Succeeded; a resource discovery does not know fails after a minute.
  ;; gr8s stores one form per resource, so there is nothing to rewrite.
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.resources::create-core-resource store "configmaps"
                                (gr8s.resources::core-object "apiVersion" "v1" "kind" "ConfigMap"
                                                   "metadata" (gr8s.resources::core-object "name" "one"))
                                "default")
    (gr8s.resources::create-core-resource store "storageversionmigrations" (svm-test-object "cm" "" "configmaps") nil)
    (gr8s.resources::create-core-resource store "storageversionmigrations" (svm-test-object "foo" "" "foo") nil)
    (let ((now (get-universal-time)))
      (gr8s.resources::reconcile-storage-version-migrations store :now now)
      (let ((succeeded (svm-test-condition store "cm" "Succeeded"))
            (running (svm-test-condition store "cm" "Running")))
        (is (equal "True" (gethash "status" succeeded)))
        (is (equal "StorageVersionMigrationSucceeded" (gethash "reason" succeeded)))
        (is (equal "The migration is running, 1 objects verified migrated" (gethash "message" running)))
        (is (plusp (length (gethash "resourceVersion"
                                    (gethash "status" (gr8s.resources::get-core-resource store "storageversionmigrations" nil "cm")))))))
      ;; Within the grace period an unknown resource is left alone.
      (is (null (svm-test-condition store "foo" "Failed")))
      (gr8s.resources::reconcile-storage-version-migrations store :now (+ now 61))
      (let ((failed (svm-test-condition store "foo" "Failed")))
        (is (equal "True" (gethash "status" failed)))
        (is (search "unable to obtain GVR from discovery" (gethash "message" failed))))
      ;; A finished migration is not touched again.
      (let ((before (gethash "resourceVersion" (gethash "metadata" (gr8s.resources::get-core-resource store "storageversionmigrations" nil "cm")))))
        (gr8s.resources::reconcile-storage-version-migrations store :now (+ now 120))
        (is (equal before (gethash "resourceVersion"
                                   (gethash "metadata" (gr8s.resources::get-core-resource store "storageversionmigrations" nil "cm")))))))))

(test typed-resource-normalizers-preserve-discovery-traits-and-unknown-resources
  (signals type-error
    (gr8s.resources::normalize-typed-api-spec "unregistered" nil))
  (let* ((unknown (gr8s.resources::core-object "spec" (gr8s.resources::core-object "untouched" t)))
         (before (gr8s.resources::copy-core-object unknown)))
    (is (eq unknown (gr8s.resources::normalize-typed-api-spec "unregistered" unknown)))
    (is (equalp before unknown)))
  (is-true (gr8s.resources::typed-api-trait-p "flowschemas" :status))
  (is-true (gr8s.resources::typed-api-trait-p "flowschemas" :generation))
  (is-false (gr8s.resources::typed-api-trait-p "leases" :status))
  (is (equal "io.k8s.api.coordination.v1.Lease"
             (gr8s.resources::typed-api-schema-name "leases"))))

;; KEP-4192: a migration stores each object again, a custom resource at its storage version.
(test storage-version-migrations-rewrite-objects-at-the-storage-version
  (with-temporary-store (store directory)
    (values directory)
    (flet ((version (name storage)
             (gr8s.resources::core-object "name" name "served" t "storage" storage
                                          "schema" (gr8s.resources::core-object
                                                    "openAPIV3Schema" (gr8s.resources::core-object
                                                                       "type" "object" "x-kubernetes-preserve-unknown-fields" t))))
           (stored (key) (gr8s.store::with-store-lock (store) (gr8s.resources::copy-core-object (gethash key (gr8s.store::pod-store-resources store))))))
      (gr8s.resources::create-core-resource
       store "customresourcedefinitions"
       (gr8s.resources::core-object
        "apiVersion" "apiextensions.k8s.io/v1" "kind" "CustomResourceDefinition"
        "metadata" (gr8s.resources::core-object "name" "widgets.example.com")
        "spec" (gr8s.resources::core-object
                "group" "example.com" "scope" "Namespaced"
                "names" (gr8s.resources::core-object "plural" "widgets" "singular" "widget" "kind" "Widget" "listKind" "WidgetList")
                "versions" (vector (version "v1" t) (version "v2" nil))))
       nil)
      ;; A Widget written while v1 was the storage version.
      (let ((key (list "custom:example.com/widgets" "default" "one")))
        (gr8s.resources::with-core-write (store)
          (let ((resources (gr8s.resources::copy-core-resource-index store))
                (revision (1+ (gr8s.store::pod-store-resource-revision store))))
            (setf (gethash key resources)
                  (gr8s.resources::core-object "apiVersion" "example.com/v1" "kind" "Widget"
                                               "metadata" (gr8s.resources::core-object
                                                           "name" "one" "namespace" "default" "uid" "widget-uid"
                                                           "resourceVersion" (write-to-string revision))))
            (gr8s.resources::commit-core-resources store resources revision)))
        ;; v2 becomes the storage version; a migration rewrites the Widget at v2.
        (gr8s.resources::update-core-resource
         store "customresourcedefinitions" nil "widgets.example.com"
         (lambda (crd)
           (setf (gethash "versions" (gethash "spec" crd)) (vector (version "v1" nil) (version "v2" t)))
           crd))
        (let ((before (gethash "resourceVersion" (gethash "metadata" (stored key)))))
          (gr8s.resources::create-core-resource store "storageversionmigrations" (svm-test-object "widgets" "example.com" "widgets") nil)
          (gr8s.resources::reconcile-storage-version-migrations store)
          (is (equal "True" (gethash "status" (svm-test-condition store "widgets" "Succeeded"))))
          (is (equal "example.com/v2" (gethash "apiVersion" (stored key))))
          (is (not (equal before (gethash "resourceVersion" (gethash "metadata" (stored key)))))))))))

;; KEP-4817: only a driver's writers set its status.devices entries, and only a binder
;; changes a claim's allocation, as upstream's granular status authorization requires.
(test resource-claim-status-writes-need-driver-and-binding-permission
  (with-temporary-store (store path)
    (values path)
    (flet ((grant (name resources verbs &optional names)
             (gr8s.resources::create-core-resource
              store "clusterroles"
              (gr8s.resources::core-object
               "metadata" (gr8s.resources::core-object "name" name)
               "rules" (vector (let ((rule (gr8s.resources::core-object "apiGroups" #("resource.k8s.io")
                                                                        "resources" (coerce resources 'vector)
                                                                        "verbs" (coerce verbs 'vector))))
                                 (when names (setf (gethash "resourceNames" rule) (coerce names 'vector)))
                                 rule)))
              nil)
             (gr8s.resources::create-core-resource
              store "clusterrolebindings"
              (gr8s.resources::core-object
               "metadata" (gr8s.resources::core-object "name" name)
               "roleRef" (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "ClusterRole" "name" name)
               "subjects" (vector (gr8s.resources::core-object "kind" "User" "name" "driver" "apiGroup" "rbac.authorization.k8s.io")))
              nil))
           (write-status (status)
             (let ((gr8s.resources::*typed-api-status-write* t)
                   (gr8s.resources::*authenticated-api-identity*
                     (gr8s.resources::make-api-user-identity :username "driver" :groups #("system:authenticated"))))
               (handler-case
                   (progn (gr8s.resources::update-core-resource
                           store "resourceclaims" "default" "claim"
                           (lambda (object) (setf (gethash "status" object) status) object))
                          nil)
                 (kubernetes-error (condition) (gr8s.model::kubernetes-error-message condition)))))
           (allocation ()
             (gr8s.resources::core-object
              "devices" (gr8s.resources::core-object
                         "results" (vector (gr8s.resources::core-object "request" "gpu" "driver" "gpu.example.com"
                                                                        "pool" "node-a" "device" "gpu-0")))
              "nodeSelector" (gr8s.resources::core-object
                              "nodeSelectorTerms"
                              (vector (gr8s.resources::core-object
                                       "matchFields" (vector (gr8s.resources::core-object "key" "metadata.name" "operator" "In"
                                                                                          "values" #("node-a"))))))))
           (device (driver)
             (gr8s.resources::core-object "driver" driver "pool" "node-a" "device" "gpu-0"
                                          "conditions" (vector (gr8s.resources::core-object
                                                                "type" "Ready" "status" "True" "reason" "Ready" "message" "ready"
                                                                "lastTransitionTime" "2026-12-07T00:00:00Z")))))
      (gr8s.resources::create-core-resource
       store "resourceclaims"
       (gr8s.resources::core-object
        "apiVersion" "resource.k8s.io/v1" "kind" "ResourceClaim"
        "metadata" (gr8s.resources::core-object "name" "claim")
        "spec" (gr8s.resources::core-object
                "devices" (gr8s.resources::core-object
                           "requests" (vector (gr8s.resources::core-object
                                               "name" "gpu" "exactly" (gr8s.resources::core-object "deviceClassName" "gpu"))))))
       "default")
      (grant "claims" '("resourceclaims" "resourceclaims/status") '("get" "update" "patch"))
      ;; Allocating needs resourceclaims/binding.
      (is (search "requires resource=\"resourceclaims/binding\"" (write-status (gr8s.resources::core-object "allocation" (allocation)))))
      (grant "binder" '("resourceclaims/binding") '("update"))
      (is (null (write-status (gr8s.resources::core-object "allocation" (allocation)))))
      ;; Reporting a driver's devices needs resourceclaims/driver for that driver.
      (is (search "requires resource=\"resourceclaims/driver\""
                  (write-status (gr8s.resources::core-object "allocation" (allocation) "devices" (vector (device "gpu.example.com"))))))
      (grant "gpu-driver" '("resourceclaims/driver") '("arbitrary-node:update") '("gpu.example.com"))
      (is (null (write-status (gr8s.resources::core-object "allocation" (allocation) "devices" (vector (device "gpu.example.com"))))))
      ;; The drivers whose entries changed, as upstream keys them.
      (is (equal '("a" "b")
                 (gr8s.resources::resource-claim-modified-drivers
                  (gr8s.resources::core-object "devices" (vector (gr8s.resources::core-object "driver" "a" "pool" "p" "device" "x")
                                                                 (gr8s.resources::core-object "driver" "c" "pool" "p" "device" "z")))
                  (gr8s.resources::core-object "devices" (vector (gr8s.resources::core-object "driver" "b" "pool" "p" "device" "y")
                                                                 (gr8s.resources::core-object "driver" "c" "pool" "p" "device" "z")))))))))

;; KEP-4381: as upstream's node authorizer and NodeRestriction, a node writes only its own ResourceSlices.
(test nodes-write-only-their-own-resource-slices
  (with-temporary-store (store path)
    (values path)
    (let ((node-a (gr8s.resources::make-api-user-identity :username "system:node:node-a"
                                                          :groups #("system:nodes" "system:authenticated"))))
      (flet ((slice (name node)
               (gr8s.resources::core-object
                "apiVersion" "resource.k8s.io/v1" "kind" "ResourceSlice"
                "metadata" (gr8s.resources::core-object "name" name)
                "spec" (gr8s.resources::core-object
                        "driver" "gpu.example.com" "nodeName" node
                        "pool" (gr8s.resources::core-object "name" node "generation" 1 "resourceSliceCount" 1)
                        "devices" (vector (gr8s.resources::core-object "name" "gpu-0")))))
             (allowed (verb name)
               (gr8s.resources::node-authorizer-allows-p store node-a verb "resource.k8s.io" "resourceslices" name nil))
             (refusal (function)
               (handler-case (progn (funcall function) nil)
                 (kubernetes-error (condition)
                   (list (gr8s.model::kubernetes-error-status-code condition) (gr8s.model::kubernetes-error-message condition))))))
        (gr8s.resources::create-core-resource store "resourceslices" (slice "theirs" "node-b") nil)
        (let ((gr8s.resources::*authenticated-api-identity* node-a))
          ;; It may create its own, and only its own.
          (is (null (refusal (lambda () (gr8s.resources::create-core-resource store "resourceslices" (slice "mine" "node-a") nil)))))
          (is (equal (list 403 "resourceslices.resource.k8s.io \"stolen\" is forbidden: can only create ResourceSlice with the same NodeName as the requesting node")
                     (refusal (lambda () (gr8s.resources::create-core-resource store "resourceslices" (slice "stolen" "node-b") nil)))))
          ;; Nor may it delete another node's.
          (is (eql 403 (first (refusal (lambda () (gr8s.resources::delete-core-resource store "resourceslices" nil "theirs")))))))
        ;; The node authorizer lets it change only what names it.
        (is-true (allowed "create" nil))
        (is-true (allowed "update" "mine"))
        (is-false (allowed "update" "theirs"))
        (is-false (allowed "list" nil))))))

;; KEP-3488: a binding's Audit action and a policy's auditAnnotations go to the request's audit
;; event, as upstream's dispatcher publishes them, whether the request is denied or not.
(test validating-admission-policy-audit-goes-to-the-audit-event
  (with-typed-http (store)
    (values store)
    (typed-policed-namespaces)
    (typed-policy "validatingadmissionpolicies" "audited" "validatingadmissionpolicybindings"
                  (gr8s.resources::core-object "validationActions" #("Audit" "Deny"))
                  "validations" (vector (gr8s.resources::core-object "expression" "true")
                                        (gr8s.resources::core-object "expression" "object.data.mode == 'on'"
                                                                     "message" "mode must be on"))
                  "auditAnnotations" (vector (gr8s.resources::core-object "key" "mode" "valueExpression" "object.data.mode")
                                             (gr8s.resources::core-object "key" "skipped" "valueExpression" "null")))
    (let ((saved gr8s.apiserver::*audit-annotations*))
      (unwind-protect
           (progn
             (setf gr8s.apiserver::*audit-annotations* (make-hash-table :test #'equal))
             (typed-check 422 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "off" "mode" "off"))
             (let ((annotations gr8s.apiserver::*audit-annotations*))
               (is (equal "off" (gethash "audited/mode" annotations)))
               (is (null (nth-value 1 (gethash "audited/skipped" annotations))))
               (is (equal "[{\"message\":\"mode must be on\",\"policy\":\"audited\",\"binding\":\"audited\",\"expressionIndex\":1,\"validationActions\":[\"Audit\",\"Deny\"]}]"
                          (gethash "validation.policy.admission.k8s.io/validation_failure" annotations))))
             (setf gr8s.apiserver::*audit-annotations* (make-hash-table :test #'equal))
             (typed-check 201 "/api/v1/namespaces/policed/configmaps" :method :post :object (typed-configmap "on" "mode" "on"))
             (is (equal "on" (gethash "audited/mode" gr8s.apiserver::*audit-annotations*)))
             (is (null (nth-value 1 (gethash "validation.policy.admission.k8s.io/validation_failure"
                                             gr8s.apiserver::*audit-annotations*)))))
        (setf gr8s.apiserver::*audit-annotations* saved)))))

(test audit-events-carry-admission-annotations
  (let ((annotations (make-hash-table :test #'equal)))
    (setf (gethash "b/key" annotations) "2" (gethash "a/key" annotations) "1")
    (let ((event (gr8s.apiserver::build-api-audit-event nil "create" "" "configmaps" "x" "ns"
                                                        "127.0.0.1" "test" "/api/v1/namespaces/ns/configmaps" 201
                                                        annotations)))
      (is (equal "{\"a/key\":\"1\",\"b/key\":\"2\"}" (com.inuoe.jzon:stringify (gethash "annotations" event))))))
  (is (null (nth-value 1 (gethash "annotations" (gr8s.apiserver::build-api-audit-event
                                                 nil "get" "" "pods" nil nil nil nil "/" 200 (make-hash-table)))))))

;; KEP-3488: a policy's expressions are compiled when it is written, as upstream's validation
;; compiles them, so one that can't run is refused at once rather than failing every request.
(test validating-admission-policy-expressions-are-compiled-when-written
  (with-typed-http (store)
    (values store)
    (flet ((policy (name &rest spec)
             (gr8s.resources::core-object
              "metadata" (gr8s.resources::core-object "name" name)
              "spec" (let ((body (apply #'gr8s.resources::core-object spec)))
                       (setf (gethash "matchConstraints" body)
                             (gr8s.resources::core-object "resourceRules" (vector (typed-policy-rule "configmaps"))))
                       body)))
           (validation (expression &rest more) (apply #'gr8s.resources::core-object "expression" expression more)))
      (flet ((refused (object field)
               (let ((status (typed-check 422 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
                                          :method :post :object object)))
                 (is (search field (gethash "message" status)) "~A in ~A" field (gethash "message" status))
                 (is (search "compilation failed" (gethash "message" status))))))
        (refused (policy "syntax" "validations" (vector (validation "object.data.mode ==")))
                 "spec.validations[0].expression")
        (refused (policy "undeclared" "validations" (vector (validation "params.limit > 1")))
                 "spec.validations[0].expression")
        (refused (policy "not-bool" "validations" (vector (validation "'yes'")))
                 "spec.validations[0].expression")
        (refused (policy "message" "validations" (vector (validation "true" "messageExpression" "1 + 1")))
                 "spec.validations[0].messageExpression")
        (refused (policy "variable" "variables" (vector (gr8s.resources::core-object "name" "v" "expression" "object.("))
                         "validations" (vector (validation "true")))
                 "spec.variables[0].expression")
        (refused (policy "annotation" "auditAnnotations" (vector (gr8s.resources::core-object "key" "k" "valueExpression" "1")))
                 "spec.auditAnnotations[0].valueExpression")
        (refused (policy "condition" "matchConditions" (vector (gr8s.resources::core-object "name" "c" "expression" "nope"))
                         "validations" (vector (validation "true")))
                 "spec.matchConditions[0].expression"))
      ;; Well-formed expressions, params with a paramKind, and dyn results are accepted.
      (typed-check 201 "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" :method :post
        :object (policy "fine" "paramKind" (gr8s.resources::core-object "apiVersion" "v1" "kind" "ConfigMap")
                        "variables" (vector (gr8s.resources::core-object "name" "mode" "expression" "object.data.mode"))
                        "validations" (vector (validation "variables.mode == params.data.mode"
                                                          "messageExpression" "'mode is ' + variables.mode"))
                        "auditAnnotations" (vector (gr8s.resources::core-object "key" "k" "valueExpression" "object.data.mode")))))))

;; KEP-3962: as upstream validates a MutatingAdmissionPolicy, it needs a resource rule, may match
;; only operations that can be mutated, and its expressions are compiled when it is written.
(test mutating-admission-policies-are-validated-and-compiled-when-written
  (with-typed-http (store)
    (values store)
    (flet ((policy (name &key (operations #("CREATE" "UPDATE")) (rules t) conditions
                              (mutation (gr8s.resources::core-object
                                         "patchType" "ApplyConfiguration"
                                         "applyConfiguration" (gr8s.resources::core-object
                                                               "expression" "Object{ metadata: Object.metadata{ labels: {'a': 'b'} } }"))))
             (let ((spec (gr8s.resources::core-object
                          "matchConstraints" (gr8s.resources::core-object
                                              "resourceRules" (if rules
                                                                  (vector (gr8s.resources::core-object
                                                                           "operations" operations "apiGroups" #("")
                                                                           "apiVersions" #("v1") "resources" #("configmaps")))
                                                                  #()))
                          "mutations" (vector mutation))))
               (when conditions (setf (gethash "matchConditions" spec) conditions))
               (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name) "spec" spec))))
      (flet ((refused (object text)
               (let ((status (typed-check 422 "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies"
                                          :method :post :object object)))
                 (is (search text (gethash "message" status)) "~A in ~A" text (gethash "message" status)))))
        (refused (policy "delete" :operations #("CREATE" "DELETE"))
                 "operations: Unsupported value: \"DELETE\"")
        (refused (policy "no-rules" :rules nil) "spec.matchConstraints.resourceRules: Required value")
        (refused (policy "bad-apply" :mutation (gr8s.resources::core-object
                                                "patchType" "ApplyConfiguration"
                                                "applyConfiguration" (gr8s.resources::core-object "expression" "Object{")))
                 "spec.mutations[0].applyConfiguration.expression: Invalid value")
        (refused (policy "bad-patch" :mutation (gr8s.resources::core-object
                                                "patchType" "JSONPatch"
                                                "jsonPatch" (gr8s.resources::core-object "expression" "[JSONPatch{op: 'add', path: params.p}]")))
                 "spec.mutations[0].jsonPatch.expression: Invalid value")
        (refused (policy "bad-condition" :conditions (vector (gr8s.resources::core-object "name" "c" "expression" "'x'")))
                 "spec.matchConditions[0].expression"))
      (typed-check 201 "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies" :method :post
        :object (policy "fine" :operations #("*")))
      (typed-check 201 "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies" :method :post
        :object (policy "patch" :mutation (gr8s.resources::core-object
                                           "patchType" "JSONPatch"
                                           "jsonPatch" (gr8s.resources::core-object
                                                        "expression" "[JSONPatch{op: 'add', path: '/data/x', value: 'y'}]")))))))
