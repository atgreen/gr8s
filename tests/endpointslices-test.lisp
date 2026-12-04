;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify EndpointSlice API interoperability and actual selector-Service
;;;; observations, including named-port partitions, terminating readiness, manual
;;;; backends, durable identities, exact owner UID deletion and live watches.

(in-package #:gr8s/tests)
(def-suite endpointslices :in gr8s)
(in-suite endpointslices)

(defun endpointslice-test-object (name &optional (address "192.0.2.9") (target 8080))
  "Build an independently managed, selectorless IPv4 backend."
  (gr8s.resources::core-object "apiVersion" "discovery.k8s.io/v1" "kind" "EndpointSlice"
                    "metadata" (gr8s.resources::core-object "name" name "labels" (gr8s.resources::core-object "kubernetes.io/service-name" "web"))
                    "addressType" "IPv4" "endpoints" (vector (gr8s.resources::core-object "addresses" (vector address)))
                    "ports" (vector (gr8s.resources::core-object "port" target))))

(defun create-endpointslice-test-pod (store name namespace address
                                      &key (addresses (list address)) (target 7777) (ready t) (label "web") (node "worker-a"))
  "Persist an actual assigned Pod and a real-shaped agent observation for controller tests."
  (let* ((object (com.inuoe.jzon:parse *valid-pod-json*))
         (metadata (gethash "metadata" object))
         (container (aref (gethash "containers" (gethash "spec" object)) 0)))
    (setf (gethash "name" metadata) name (gethash "namespace" metadata) namespace
          (gethash "labels" metadata) (gr8s.resources::core-object "app" label)
          (gethash "ports" container) (vector (gr8s.resources::core-object "name" "http" "containerPort" target)))
    (let ((pod (create-pod store (parse-pod object))))
      (gr8s.controllers::persist-pod-assignment store pod node)
      (gr8s.controllers::update-pod-observed-status store pod
        (gr8s.resources::core-object "phase" "Running" "podIP" address
                          "podIPs" (map 'vector (lambda (ip) (gr8s.resources::core-object "ip" ip)) addresses)
                          "conditions" (vector (gr8s.resources::core-object "type" "Ready" "status" (if ready "True" "False")))))
      (get-pod store namespace name))))

(test endpointslices-partition-dual-stack-pod-addresses-by-service-family
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-id" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
    (gr8s.resources::ensure-default-service-cidr store)
    (gr8s.resources::create-core-resource
     store "servicecidrs"
     (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "v6")
                        "spec" (gr8s.resources::core-object "cidrs" #("fd00:96::/112")))
     nil)
    (let ((service (service-test-object "web" "http")))
      (setf (gethash "ipFamilyPolicy" (gethash "spec" service)) "RequireDualStack"
            (gethash "ipFamilies" (gethash "spec" service)) #("IPv4" "IPv6"))
      (gr8s.resources::create-core-resource store "services" service "alpha"))
    (create-endpointslice-test-pod
     store "dual" "alpha" "192.0.2.1" :addresses '("192.0.2.1" "2001:db8::1"))
    (gr8s.controllers::reconcile-endpointslices store)
    (let ((slices (sort (gr8s.resources::list-core-resources store "endpointslices" "alpha")
                        #'string< :key (lambda (slice) (gethash "addressType" slice)))))
      (is (= 2 (length slices)))
      (is (equal '("IPv4" "IPv6") (mapcar (lambda (slice) (gethash "addressType" slice)) slices)))
      (is (equal '("192.0.2.1" "2001:db8::1")
                 (mapcar (lambda (slice)
                           (aref (gethash "addresses" (aref (gethash "endpoints" slice) 0)) 0))
                         slices))))))

(test endpointslices-partition-real-observations-and-recover-without-journal-churn
  (with-temporary-store (store directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-id" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
    (gr8s.resources::create-core-resource store "services" (service-test-object "web" "http") "alpha")
    (create-endpointslice-test-pod store "one" "alpha" "192.0.2.1")
    (create-endpointslice-test-pod store "two" "alpha" "192.0.2.2" :target 8888 :ready nil)
    (create-endpointslice-test-pod store "foreign" "beta" "192.0.2.3")
    (create-endpointslice-test-pod store "unmatched" "alpha" "192.0.2.4" :label "other")
    (gr8s.controllers::reconcile-endpointslices store)
    (let* ((slices (gr8s.resources::list-core-resources store "endpointslices" "alpha"))
           (uids (sort (mapcar (lambda (o) (gethash "uid" (gethash "metadata" o))) slices) #'string<))
           (revision (gr8s.store::pod-store-resource-revision store)))
      (is (= 2 (length slices)))
      (is (= 2 (reduce #'+ slices :key (lambda (o) (length (gethash "endpoints" o))))))
      (is (equal '(7777 8888) (sort (mapcar (lambda (o) (gethash "port" (aref (gethash "ports" o) 0))) slices) #'<)))
      (let ((ready-slice (find 7777 slices :key (lambda (o) (gethash "port" (aref (gethash "ports" o) 0))))))
        (is (eq t (gethash "ready" (gethash "conditions" (aref (gethash "endpoints" ready-slice) 0))))))
      (gr8s.controllers::reconcile-endpointslices store)
      (is (= revision (gr8s.store::pod-store-resource-revision store)))
      (let ((reopened (open-store directory)))
        (gr8s.controllers::reconcile-endpointslices reopened)
        (is (= revision (gr8s.store::pod-store-resource-revision reopened)))
        (is (equal uids (sort (mapcar (lambda (o) (gethash "uid" (gethash "metadata" o)))
                                     (gr8s.resources::list-core-resources reopened "endpointslices" "alpha")) #'string<))))
      (gr8s.store::mark-pod-deleting store "alpha" "one")
      (gr8s.controllers::reconcile-endpointslices store)
      (let* ((slice (find 7777 (gr8s.resources::list-core-resources store "endpointslices" "alpha")
                          :key (lambda (o) (gethash "port" (aref (gethash "ports" o) 0)))))
             (conditions (gethash "conditions" (aref (gethash "endpoints" slice) 0))))
        (is (null (gethash "ready" conditions)))
        (is (eq t (gethash "serving" conditions)))
        (is (eq t (gethash "terminating" conditions)))))))

(test endpointslices-preserve-manual-backends-and-service-uid-boundaries
  (with-temporary-store (store directory)
    (let* ((input (service-test-object "web"))
           (manual (gr8s.resources::create-core-resource store "endpointslices" (endpointslice-test-object "manual") "alpha")))
      (remhash "selector" (gethash "spec" input))
      (let* ((service (gr8s.resources::create-core-resource store "services" input "alpha"))
             (port (aref (gethash "ports" (gethash "spec" service)) 0)))
        (gr8s.controllers::reconcile-endpointslices store)
        (is (equal '(("192.0.2.9" 8080)) (gr8s.controllers::service-pod-endpoints store service port)))
        (is (equal (gethash "uid" (gethash "metadata" manual))
                   (gethash "uid" (gethash "metadata" (first (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))))
        (gr8s.resources::delete-core-resource store "services" "alpha" "web")
        (gr8s.controllers::collect-orphaned-api-objects (make-reconciler store (make-fake-runtime)))
        (is (= 1 (length (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))
        (setf (gethash "selector" (gethash "spec" input)) (gr8s.resources::core-object "app" "web"))
        (let ((replacement (gr8s.resources::create-core-resource store "services" input "alpha")))
          (gr8s.controllers::reconcile-endpointslices store)
          (is (= 2 (length (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))
          (gr8s.resources::delete-core-resource store "services" "alpha" "web" :uid (gethash "uid" (gethash "metadata" replacement)))
          (gr8s.controllers::collect-orphaned-api-objects (make-reconciler store (make-fake-runtime)))
          (is (= 1 (length (gr8s.resources::list-core-resources store "endpointslices" "alpha")))))))))

(test endpointslice-http-wire-discovery-validation-and-collection-deletion
  (with-core-api (store path)
    (let* ((collection "/apis/discovery.k8s.io/v1/namespaces/alpha/endpointslices")
           (created (check-core-status 201 collection :method :post :object (endpointslice-test-object "manual"))))
      (is (equal "discovery.k8s.io/v1" (gethash "groupVersion" (check-core-status 200 "/apis/discovery.k8s.io/v1"))))
      (is (gethash "io.k8s.api.discovery.v1.EndpointSlice" (gethash "schemas" (gethash "components"
          (check-core-status 200 "/openapi/v3/apis/discovery.k8s.io/v1")))))
      (setf (gethash "addressType" created) "IPv6")
      (check-core-status 422 (concatenate 'string collection "/manual") :method :put :object created)
      (check-core-status 422 collection :method :post :object (endpointslice-test-object "bad" "127.0.0.1"))
      (let* ((metadata (core-test-protobuf '((1 "typed") (6 ""))))
             (conditions (core-test-protobuf '((1 0))))
             (endpoint (core-test-protobuf (list (list 1 "192.0.2.10") (list 2 conditions))))
             (port (core-test-protobuf '((1 "") (2 "TCP") (3 8080))))
             (request (core-test-protobuf-envelope "EndpointSlice"
                         (list (list 1 metadata) (list 2 endpoint) (list 3 port) (list 4 "IPv4")) "discovery.k8s.io/v1"))
             (response (check-core-status 201 collection :method :post :content-type "application/vnd.kubernetes.protobuf" :octets request)))
        (is (null (gethash "ready" (gethash "conditions" (aref (gethash "endpoints" response) 0)))))
        (is (plusp (length (gethash "resourceVersion" (gethash "metadata" response))))))
      (check-core-status 200 collection :method :delete)
      (is (null (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))))

(test endpointslices-bound-chunks-and-honor-publish-not-ready
  (with-temporary-store (store directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-id" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
    (let ((input (service-test-object "web" "http")))
      (setf (gethash "publishNotReadyAddresses" (gethash "spec" input)) t
            (gethash "clusterIP" (gethash "spec" input)) "None")
      (gr8s.resources::create-core-resource store "services" input "alpha"))
    (dotimes (index 101)
      (create-endpointslice-test-pod store (format nil "pod-~D" index) "alpha" (format nil "192.0.2.~D" (1+ index)) :ready nil))
    (gr8s.controllers::reconcile-endpointslices store)
    (let ((slices (gr8s.resources::list-core-resources store "endpointslices" "alpha")))
      (is (equal '(1 100) (sort (mapcar (lambda (o) (length (gethash "endpoints" o))) slices) #'<)))
      (dolist (slice slices)
        (is (equal "" (gethash "service.kubernetes.io/headless" (gethash "labels" (gethash "metadata" slice)))))
        (loop for endpoint across (gethash "endpoints" slice)
              do (is (eq t (gethash "ready" (gethash "conditions" endpoint))))
                 (is (null (gethash "serving" (gethash "conditions" endpoint)))))))
    (let ((revision (gr8s.store::pod-store-resource-revision store)))
      (gr8s.controllers::reconcile-endpointslices store)
      (is (= revision (gr8s.store::pod-store-resource-revision store))))))

(test endpointslices-reject-false-arrays-and-allocate-typed-generated-names
  (with-temporary-store (store directory)
    (let ((input (endpointslice-test-object "manual")))
      (setf (gethash "endpoints" input) nil)
      (signals kubernetes-error (gr8s.resources::create-core-resource store "endpointslices" input "alpha")))
    (let* ((input (endpointslice-test-object "")) (metadata (gethash "metadata" input)))
      (setf (gethash "generateName" metadata) (make-string 100 :initial-element #\a))
      (let ((created (gr8s.resources::create-core-resource store "endpointslices" input "alpha")))
        (is (= 63 (length (gethash "name" (gethash "metadata" created)))))))))

(test endpointslices-ignore-unlabeled-manual-slices
  (with-temporary-store (store directory)
    (let ((manual (endpointslice-test-object "unlabeled")))
      (remhash "labels" (gethash "metadata" manual))
      (gr8s.resources::create-core-resource store "endpointslices" manual "alpha"))
    (let ((service (gr8s.resources::create-core-resource store "services" (service-test-object "web") "alpha")))
      (gr8s.controllers::reconcile-endpointslices store)
      (is (= 2 (length (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))
      (is (null (gr8s.controllers::service-pod-endpoints store service (aref (gethash "ports" (gethash "spec" service)) 0)))))
    (is (gr8s.resources::get-core-resource store "endpointslices" "alpha" "unlabeled"))))

(test endpointslice-generations-distinguish-label-data-and-annotation-updates
  (with-temporary-store (store directory)
    (let* ((input (endpointslice-test-object "manual")) (metadata (gethash "metadata" input)))
      (setf (gethash "generation" metadata) 999)
      (is (= 1 (gethash "generation" (gethash "metadata" (gr8s.resources::create-core-resource store "endpointslices" input "alpha"))))))
    (let ((annotated (gr8s.resources::update-core-resource store "endpointslices" "alpha" "manual"
                       (lambda (object) (setf (gethash "annotations" (gethash "metadata" object)) (gr8s.resources::core-object "example.com/note" "new")) object))))
      (is (= 1 (gethash "generation" (gethash "metadata" annotated)))))
    (let ((relabeled (gr8s.resources::update-core-resource store "endpointslices" "alpha" "manual"
                       (lambda (object) (setf (gethash "app" (gethash "labels" (gethash "metadata" object))) "changed") object))))
      (is (= 2 (gethash "generation" (gethash "metadata" relabeled)))))
    (let ((changed (gr8s.resources::update-core-resource store "endpointslices" "alpha" "manual"
                       (lambda (object) (setf (gethash "port" (aref (gethash "ports" object) 0)) 9090
                                              (gethash "resourceVersion" (gethash "metadata" object)) "") object))))
      (is (= 3 (gethash "generation" (gethash "metadata" changed)))))))

(test endpointslice-create-treats-empty-and-null-resource-versions-as-unset
  (with-temporary-store (store directory)
    (dolist (value (list "" 'cl::null))
      (let* ((input (endpointslice-test-object (if (stringp value) "empty" "null")))
             (metadata (gethash "metadata" input)))
        (setf (gethash "resourceVersion" metadata) value)
        (is (plusp (length (gethash "resourceVersion" (gethash "metadata"
           (gr8s.resources::create-core-resource store "endpointslices" input "alpha"))))))))
    (let ((input (endpointslice-test-object "nonempty")))
      (setf (gethash "resourceVersion" (gethash "metadata" input)) "1")
      (signals kubernetes-error (gr8s.resources::create-core-resource store "endpointslices" input "alpha")))))

(test generated-endpointslices-pass-admission-as-the-controller
  ;; While admission is configured, each generated slice is admitted as upstream's
  ;; endpointslice controller writes it: mutations land and refusals hold the write back.
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-id" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
    (flet ((policy (name operations expression)
             (gr8s.resources::create-core-resource store "validatingadmissionpolicies"
               (gr8s.resources::core-object
                "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
                "metadata" (gr8s.resources::core-object "name" name)
                "spec" (gr8s.resources::core-object
                        "matchConstraints" (gr8s.resources::core-object
                                            "resourceRules" (vector (gr8s.resources::core-object
                                                                     "apiGroups" #("discovery.k8s.io") "apiVersions" #("v1")
                                                                     "operations" operations "resources" #("endpointslices"))))
                        "validations" (vector (gr8s.resources::core-object "expression" expression "message" name))))
               nil)
             (gr8s.resources::create-core-resource store "validatingadmissionpolicybindings"
               (gr8s.resources::core-object
                "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicyBinding"
                "metadata" (gr8s.resources::core-object "name" name)
                "spec" (gr8s.resources::core-object "policyName" name "validationActions" #("Deny")))
               nil)))
      (policy "controller-only" #("CREATE" "UPDATE")
              "request.userInfo.username == 'system:serviceaccount:kube-system:endpointslice-controller'")
      (policy "no-second-endpoint" #("UPDATE") "size(object.endpoints) < 2")
      (gr8s.resources::create-core-resource store "services" (service-test-object "web" "http") "alpha")
      (create-endpointslice-test-pod store "one" "alpha" "192.0.2.1")
      (gr8s.controllers::reconcile-endpointslices store)
      ;; Created, as the controller.
      (let ((slices (gr8s.resources::list-core-resources store "endpointslices" "alpha")))
        (is (= 1 (length slices)))
        (is (= 1 (length (gethash "endpoints" (first slices))))))
      ;; Adding a second endpoint is an update the policy refuses, so the slice stays as it was.
      (create-endpointslice-test-pod store "two" "alpha" "192.0.2.2")
      (gr8s.controllers::reconcile-endpointslices store)
      (is (= 1 (length (gethash "endpoints" (first (gr8s.resources::list-core-resources store "endpointslices" "alpha"))))))
      ;; Once allowed, the next pass writes it.
      (gr8s.resources::delete-core-resource store "validatingadmissionpolicybindings" nil "no-second-endpoint")
      (gr8s.controllers::reconcile-endpointslices store)
      (is (= 2 (length (gethash "endpoints" (first (gr8s.resources::list-core-resources store "endpointslices" "alpha")))))))))

(test generated-endpoints-pass-admission-as-the-controller
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "worker-id" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
    (gr8s.resources::create-core-resource store "validatingadmissionpolicies"
      (gr8s.resources::core-object
       "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicy"
       "metadata" (gr8s.resources::core-object "name" "one-address")
       "spec" (gr8s.resources::core-object
               "matchConstraints" (gr8s.resources::core-object
                                   "resourceRules" (vector (gr8s.resources::core-object "apiGroups" #("") "apiVersions" #("v1")
                                                                              "operations" #("CREATE" "UPDATE")
                                                                              "resources" #("endpoints"))))
               "validations" (vector (gr8s.resources::core-object
                                      "expression" "request.userInfo.username == 'system:serviceaccount:kube-system:endpoint-controller' && (!has(object.subsets) || object.subsets.all(s, !has(s.addresses) || size(s.addresses) < 2))"
                                      "message" "one address"))))
      nil)
    (gr8s.resources::create-core-resource store "validatingadmissionpolicybindings"
      (gr8s.resources::core-object
       "apiVersion" "admissionregistration.k8s.io/v1" "kind" "ValidatingAdmissionPolicyBinding"
       "metadata" (gr8s.resources::core-object "name" "one-address")
       "spec" (gr8s.resources::core-object "policyName" "one-address" "validationActions" #("Deny")))
      nil)
    (gr8s.resources::create-core-resource store "services" (service-test-object "web" "http") "alpha")
    (create-endpointslice-test-pod store "one" "alpha" "192.0.2.1")
    (gr8s.controllers::reconcile-endpoints store)
    (flet ((addresses ()
             (let ((endpoints (gr8s.resources::get-core-resource store "endpoints" "alpha" "web")))
               (reduce #'+ (gethash "subsets" endpoints #()) :key (lambda (subset) (length (gethash "addresses" subset #())))))))
      (is (= 1 (addresses)))
      (create-endpointslice-test-pod store "two" "alpha" "192.0.2.2")
      (gr8s.controllers::reconcile-endpoints store)
      (is (= 1 (addresses)))
      (gr8s.resources::delete-core-resource store "validatingadmissionpolicybindings" nil "one-address")
      (gr8s.controllers::reconcile-endpoints store)
      (is (= 2 (addresses))))))

(test named-target-ports-resolve-on-sidecar-init-containers
  ;; Upstream's FindPort also looks at restartable init containers, so a Service can name a sidecar's port.
  (let* ((object (com.inuoe.jzon:parse *valid-pod-json*))
         (spec (gethash "spec" object)))
    (setf (gethash "initContainers" spec)
          (vector (gr8s.resources::core-object "name" "sidecar" "image" "busybox" "restartPolicy" "Always"
                                     "ports" (vector (gr8s.resources::core-object "name" "http-sidecar" "containerPort" 8080)))
                  (gr8s.resources::core-object "name" "setup" "image" "busybox"
                                     "ports" (vector (gr8s.resources::core-object "name" "setup-port" "containerPort" 9090)))))
    (let ((pod (parse-pod object)))
      (is (eql 8080 (gr8s.controllers::service-port-target pod (gr8s.resources::core-object "port" 80 "targetPort" "http-sidecar"))))
      ;; An ordinary init container has finished by the time traffic arrives.
      (is (null (gr8s.controllers::service-port-target pod (gr8s.resources::core-object "port" 80 "targetPort" "setup-port")))))))

(test canonical-json-orders-nested-keys-without-changing-values-or-source
  (let* ((object (com.inuoe.jzon:parse "{\"z\":[true,false,null,{\"b\":\"line\\nquote\\\"\",\"a\":-2.5}],\"a\":{\"k\":1,\"K\":\"Ω\"}}"))
         (before (gr8s.resources::copy-core-object object)))
    (is (string= "{\"a\":{\"K\":\"Ω\",\"k\":1},\"z\":[true,false,null,{\"a\":-2.5,\"b\":\"line\\nquote\\\"\"}]}"
                 (gr8s.controllers::endpointslice-canonical-json object)))
    (is (gr8s.store::json-value-equal-p object before))
    (is (string= "{\"a\":[],\"b\":{}}"
                 (gr8s.controllers::endpointslice-canonical-json
                  (com.inuoe.jzon:parse "{\"b\":{},\"a\":[]}"))))))


;; KEP-2433: topology-mode Auto allocates zone hints by each zone's share of CPU.
(test topology-mode-auto-allocates-zone-hints-by-cpu
  (with-temporary-store (store directory)
    (values directory)
    (loop for (name zone cidr) in '(("worker-a" "zone-a" "10.88.0.0/24") ("worker-b" "zone-b" "10.88.1.0/24"))
          do (let ((labels (make-hash-table :test #'equal)))
               (setf (gethash "topology.kubernetes.io/zone" labels) zone)
               (gr8s.controllers::register-node store (gr8s.model::make-node-record :id name :name name :pod-cidr cidr :labels labels))
               (gr8s.controllers::mark-node-ready store name (get-universal-time))
               (gr8s.controllers::update-node-capacity store name (gr8s.resources::core-object "cpu" "4"))))
    (gr8s.resources::ensure-default-service-cidr store)
    (let ((service (service-test-object "web" "http")))
      (setf (gethash "annotations" (gethash "metadata" service))
            (gr8s.resources::core-object "service.kubernetes.io/topology-mode" "Auto"))
      (gr8s.resources::create-core-resource store "services" service "alpha"))
    (flet ((hinted-zones ()
             (gr8s.controllers::reconcile-endpointslices store)
             (sort (loop for slice in (gr8s.resources::list-core-resources store "endpointslices" "alpha")
                         append (loop for endpoint across (gethash "endpoints" slice)
                                      for hints = (gethash "hints" endpoint)
                                      when hints collect (gethash "name" (aref (gethash "forZones" hints) 0))))
                   #'string<)))
      ;; One endpoint for two zones is too few: no hints.
      (create-endpointslice-test-pod store "a1" "alpha" "10.88.0.11")
      (is (null (hinted-zones)))
      ;; Three in zone-a and one in zone-b: one of zone-a's serves zone-b, two hints each.
      (create-endpointslice-test-pod store "a2" "alpha" "10.88.0.12")
      (create-endpointslice-test-pod store "a3" "alpha" "10.88.0.13")
      (create-endpointslice-test-pod store "b1" "alpha" "10.88.1.11" :node "worker-b")
      (is (equal '("zone-a" "zone-a" "zone-b" "zone-b") (hinted-zones))))))
