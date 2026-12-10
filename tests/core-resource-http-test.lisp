(in-package #:gr8s/tests)
(def-suite core-resource-http :in gr8s)
(in-suite core-resource-http)

(defvar *core-api-port* nil "The kernel-assigned port of the current core API test server.")

(defun core-api-url (path)
  "Return the URL of PATH on the current core API test server."
  (format nil "http://127.0.0.1:~D~A" *core-api-port* path))

(defun core-api-request (path &key (method :get) object octets (content-type "application/json") parameters)
  (multiple-value-bind (body status)
      (drakma:http-request (core-api-url path)
                           :method method :content-type content-type :parameters parameters
                           :content (or octets (when object (com.inuoe.jzon:stringify object))))
    (values (com.inuoe.jzon:parse body :max-string-length (* 2 1024 1024)) status)))

(defmacro with-core-api ((store path) &body body)
  "Serve a fresh store on a kernel-assigned port, so no other suite's server can collide with it."
  `(with-temporary-store (,store ,path)
     (let* ((server (start-server :address "127.0.0.1" :port 0 :store ,store :runtime (make-fake-runtime)))
            (*core-api-port* (hunchentoot:acceptor-port server)))
       (unwind-protect (progn ,@body) (stop-server server)))))

(defun check-core-status (expected path &rest options)
  (multiple-value-bind (body status) (apply #'core-api-request path options)
    (is (= expected status) "~A returned ~A: ~A" path status (com.inuoe.jzon:stringify body))
    body))

(test core-resource-http-discovery-and-openapi-advertise-supported-operations
  (with-core-api (store path)
    (values store path)
    (let ((discovery (check-core-status 200 "/api/v1")))
      (dolist (name '("configmaps" "secrets"))
        (let ((resource (find name (gethash "resources" discovery) :test #'equal
                              :key (lambda (object) (gethash "name" object)))))
          (is (hash-table-p resource))
          (is (eq t (gethash "namespaced" resource)))
          (is (equal '("create" "delete" "deletecollection" "get" "list" "patch" "update" "watch")
                     (coerce (gethash "verbs" resource) 'list))))))
    (let* ((openapi (check-core-status 200 "/openapi/v3/api/v1"))
           (schemas (gethash "schemas" (gethash "components" openapi))))
      (is (gethash "io.k8s.api.core.v1.ConfigMap" schemas))
      (is (gethash "io.k8s.api.core.v1.Secret" schemas))
      (is (gethash "/api/v1/namespaces/{namespace}/configmaps" (gethash "paths" openapi))))))

(test configmap-http-workflow-preserves-versions-and-namespace-isolation
  (with-core-api (store path)
    (values store path)
    (let* ((collection "/api/v1/namespaces/alpha/configmaps")
           (item "/api/v1/namespaces/alpha/configmaps/settings")
           (original (check-core-status 201 collection :method :post
                       :object (core-fixture "ConfigMap" "settings" "data"
                                             (gr8s.resources::core-object "mode" "first" "remove" "old")))))
      (is (string= "alpha" (gethash "namespace" (gethash "metadata" original))))
      (check-core-status 404 "/api/v1/namespaces/beta/configmaps/settings")
      (let ((patched (check-core-status 200 item :method :patch :content-type "application/merge-patch+json"
                       :object (gr8s.resources::core-object "data" (gr8s.resources::core-object "mode" "second" "remove" 'null)))))
        (is (string= "second" (gethash "mode" (gethash "data" patched))))
        (is (not (nth-value 1 (gethash "remove" (gethash "data" patched))))))
      (check-core-status 409 item :method :put :object original)
      (let ((replacement (check-core-status 200 item)))
        (setf (gethash "mode" (gethash "data" replacement)) "third")
        (check-core-status 200 item :method :put :object replacement))
      (let ((listing (check-core-status 200 "/api/v1/configmaps")))
        (is (string= "ConfigMapList" (gethash "kind" listing)))
        (is (= 1 (length (gethash "items" listing)))))
      (check-core-status 200 item :method :delete
                         :object (gr8s.resources::core-object "preconditions"
                                  (gr8s.resources::core-object "uid" (gethash "uid" (gethash "metadata" original)))))
      (check-core-status 404 item))))

(test service-strategic-merge-honors-kubectl-apply-directives
  ;; podster-0i0: kubectl apply of a Service that drops a port sends $setElementOrder/ports
  ;; and a {"$patch":"delete"} list element; gr8s answered 422 and the apply failed.
  (with-core-api (store path)
    (values store path)
    (let ((item "/api/v1/namespaces/default/services/dirq"))
      (check-core-status 201 "/api/v1/namespaces/default/services" :method :post
        :object (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Service\",
          \"metadata\":{\"name\":\"dirq\",\"namespace\":\"default\"},
          \"spec\":{\"type\":\"NodePort\",\"selector\":{\"app\":\"dirq\"},
                    \"ports\":[{\"name\":\"http\",\"port\":8080,\"targetPort\":8080,\"nodePort\":30080},
                               {\"name\":\"grpc\",\"port\":50051,\"targetPort\":50051,\"nodePort\":30051}]}}"))
      (let* ((patched (check-core-status 200 item :method :patch
                        :content-type "application/strategic-merge-patch+json"
                        :object (com.inuoe.jzon:parse "{\"spec\":{
                          \"$setElementOrder/ports\":[{\"port\":50051}],
                          \"ports\":[{\"$patch\":\"delete\",\"port\":8080},{\"nodePort\":null,\"port\":50051}],
                          \"type\":\"ClusterIP\"}}")))
             (spec (gethash "spec" patched))
             (ports (coerce (gethash "ports" spec) 'list)))
        (is (equal "ClusterIP" (gethash "type" spec)))
        (is (equal '(50051) (mapcar (lambda (port) (gethash "port" port)) ports)))
        (is (equal "grpc" (gethash "name" (first ports))))
        (is (null (nth-value 1 (gethash "nodePort" (first ports)))))
        (is (null (nth-value 1 (gethash "$setElementOrder/ports" spec)))))
      ;; Ports merge by their port number rather than the list being replaced.
      (let ((ports (coerce (gethash "ports" (gethash "spec"
                             (check-core-status 200 item :method :patch
                               :content-type "application/strategic-merge-patch+json"
                               :object (com.inuoe.jzon:parse
                                        "{\"spec\":{\"ports\":[{\"name\":\"metrics\",\"port\":9090,\"targetPort\":9090}]}}"))))
                           'list)))
        (is (equal '(9090 50051) (sort (mapcar (lambda (port) (gethash "port" port)) ports) #'<)))))))

(test secret-http-normalizes-stringdata-and-enforces-delete-preconditions
  (with-core-api (store path)
    (values store path)
    (let* ((collection "/api/v1/namespaces/default/secrets")
           (item "/api/v1/namespaces/default/secrets/passwords")
           (object (check-core-status 201 collection :method :post
                     :object (core-fixture "Secret" "passwords" "stringData" (gr8s.resources::core-object "password" "first"))))
           (uid (gethash "uid" (gethash "metadata" object))))
      (is (string= "Zmlyc3Q=" (gethash "password" (gethash "data" object))))
      (is (not (nth-value 1 (gethash "stringData" object))))
      (let ((patched (check-core-status 200 item :method :patch :content-type "application/strategic-merge-patch+json"
                       :object (gr8s.resources::core-object "stringData" (gr8s.resources::core-object "password" "second")))))
        (is (string= "c2Vjb25k" (gethash "password" (gethash "data" patched)))))
      (check-core-status 409 item :method :delete :object
                         (gr8s.resources::core-object "preconditions" (gr8s.resources::core-object "uid" "not-the-secret")))
      (check-core-status 200 item :method :delete)
      (check-core-status 201 collection :method :post :object (core-fixture "Secret" "passwords"))
      (check-core-status 409 item :method :delete :object
                         (gr8s.resources::core-object "preconditions" (gr8s.resources::core-object "uid" uid))))))

(test core-resource-http-selectors-pagination-and-expiration
  (with-core-api (store path)
    (values path)
    (loop for name in '("alpha" "beta" "gamma")
          do (let ((object (core-fixture "ConfigMap" name)))
               (setf (gethash "labels" (gethash "metadata" object)) (gr8s.resources::core-object "app" "test"))
               (gr8s.resources::create-core-resource store "configmaps" object "default")))
    (let* ((collection "/api/v1/namespaces/default/configmaps")
           (page (check-core-status 200 collection :parameters '(("limit" . "1") ("labelSelector" . "app in (test,other)"))))
           (continuation (gethash "continue" (gethash "metadata" page)))
           (parameters `(("limit" . "1") ("labelSelector" . "app in (test,other)") ("continue" . ,continuation))))
      (is (= 1 (length (gethash "items" page))))
      (is (plusp (length continuation)))
      (let* ((next (check-core-status 200 collection :parameters parameters))
             (item (aref (gethash "items" next) 0)))
        (is (string= "beta" (gethash "name" (gethash "metadata" item)))))
      (gr8s.resources::create-core-resource store "configmaps" (core-fixture "ConfigMap" "delta") "default")
      (let ((page (check-core-status 200 collection :parameters parameters)))
        (is (equal "beta" (gethash "name" (gethash "metadata" (aref (gethash "items" page) 0))))))
      (let ((filtered (check-core-status 200 collection :parameters '(("fieldSelector" . "metadata.name=gamma")))))
        (is (= 1 (length (gethash "items" filtered)))))
      (check-core-status 400 collection :parameters '(("watch" . "true") ("resourceVersion" . "invalid")))
      (check-core-status 400 collection :parameters '(("fieldSelector" . "data.key=x"))))))

(test resourceslices-support-the-upstream-driver-and-node-field-selectors
  (with-core-api (store path)
    (values path)
    (flet ((slice (name driver node)
             (gr8s.resources::core-object
              "apiVersion" "resource.k8s.io/v1" "kind" "ResourceSlice"
              "metadata" (gr8s.resources::core-object "name" name)
              "spec" (gr8s.resources::core-object
                      "driver" driver "nodeName" node
                      "pool" (gr8s.resources::core-object
                              "name" "pool" "generation" 1
                              "resourceSliceCount" 1)))))
      (gr8s.resources::create-core-resource store "resourceslices"
                                  (slice "worker-a" "devices.example.com" "worker-a") nil)
      (gr8s.resources::create-core-resource store "resourceslices"
                                  (slice "worker-b" "other.example.com" "worker-b") nil))
    (let* ((response
             (check-core-status
              200 "/apis/resource.k8s.io/v1/resourceslices"
              :parameters '(("fieldSelector" .
                             "spec.driver=devices.example.com,spec.nodeName=worker-a"))))
           (items (gethash "items" response)))
      (is (= 1 (length items)))
      (is (equal "worker-a"
                 (gethash "name" (gethash "metadata" (aref items 0))))))))

(test secrets-support-the-upstream-type-field-selector
  (with-core-api (store path)
    (values path)
    (flet ((secret (name type)
             (let ((object (core-fixture "Secret" name)))
               (setf (gethash "type" object) type)
               (when (equal type "kubernetes.io/dockercfg")
                 ;; this type requires its data key; base64 of "{}".
                 (setf (gethash "data" object)
                       (gr8s.resources::core-object ".dockercfg" "e30=")))
               object)))
      (gr8s.resources::create-core-resource store "secrets" (secret "opaque" "Opaque") "default")
      (gr8s.resources::create-core-resource store "secrets"
                                  (secret "dockercfg" "kubernetes.io/dockercfg") "default"))
    (let ((collection "/api/v1/namespaces/default/secrets"))
      ;; type!= is how the prometheus-operator watches non-dockercfg secrets.
      (let ((filtered (check-core-status 200 collection
                        :parameters '(("fieldSelector" . "type!=kubernetes.io/dockercfg")))))
        (is (= 1 (length (gethash "items" filtered))))
        (is (equal "opaque" (gethash "name" (gethash "metadata" (aref (gethash "items" filtered) 0))))))
      ;; and equality on type.
      (let ((filtered (check-core-status 200 collection
                        :parameters '(("fieldSelector" . "type=kubernetes.io/dockercfg")))))
        (is (= 1 (length (gethash "items" filtered))))
        (is (equal "dockercfg" (gethash "name" (gethash "metadata" (aref (gethash "items" filtered) 0)))))))))

(test json-patch-replace-can-introduce-object-members
  (with-core-api (store path)
    (values path)
    (gr8s.resources::create-core-resource store "configmaps"
      (core-fixture "ConfigMap" "finalized" "data" (gr8s.resources::core-object)) "default")
    (let* ((item "/api/v1/namespaces/default/configmaps/finalized")
           (patched (check-core-status 200 item :method :patch
                      :content-type "application/json-patch+json"
                      :object (vector (gr8s.resources::core-object "op" "test" "path" "/metadata/finalizers" "value" 'null)
                                      (gr8s.resources::core-object
                                       "op" "replace" "path" "/metadata/finalizers"
                                       "value" #("example.test/cleanup"))))))
      (is (equalp #("example.test/cleanup") (gethash "finalizers" (gethash "metadata" patched))))
      ;; Permissive member replacement must not manufacture missing parents,
      ;; accept invalid array indices, or make remove silently succeed.
      (dolist (patch (list (gr8s.resources::core-object "op" "replace" "path" "/missing/child" "value" 1)
                          (gr8s.resources::core-object "op" "replace" "path" "/metadata/finalizers/1" "value" "x")
                          (gr8s.resources::core-object "op" "remove" "path" "/data/missing")))
        (check-core-status 422 item :method :patch :content-type "application/json-patch+json"
                           :object (vector patch))))))

(test null-metadata-fields-are-omitted-as-upstream-decodes-them
  ;; podster-q2f3: an operator dropped its owner with a JSON patch replacing
  ;; /metadata/ownerReferences with null; an upstream API server decodes that into
  ;; ObjectMeta and never serves the null, which clients that expect a list break on.
  (with-core-api (store path)
    (values path)
    (gr8s.resources::create-core-resource store "configmaps"
      (core-fixture "ConfigMap" "ca" "data" (gr8s.resources::core-object)) "default")
    (let* ((item "/api/v1/namespaces/default/configmaps/ca")
           (owner (gr8s.resources::core-object "apiVersion" "v1" "kind" "ConfigMap" "name" "owner" "uid" "u-1"))
           (owned (check-core-status 200 item :method :patch :content-type "application/json-patch+json"
                    :object (vector (gr8s.resources::core-object "op" "add" "path" "/metadata/ownerReferences"
                                                                 "value" (vector owner)))))
           (patched (check-core-status 200 item :method :patch :content-type "application/json-patch+json"
                      :object (vector (gr8s.resources::core-object "op" "replace" "path" "/metadata/ownerReferences"
                                                                   "value" 'null)))))
      (is (= 1 (length (gethash "ownerReferences" (gethash "metadata" owned)))))
      (dolist (object (list patched (check-core-status 200 item)))
        (is (not (nth-value 1 (gethash "ownerReferences" (gethash "metadata" object)))))))
    (let ((created (check-core-status 201 "/api/v1/namespaces/default/configmaps" :method :post
                     :object (gr8s.resources::core-object
                              "apiVersion" "v1" "kind" "ConfigMap"
                              "metadata" (gr8s.resources::core-object "name" "bare" "labels" 'null
                                                                      "ownerReferences" 'null)))))
      (is (not (nth-value 1 (gethash "labels" (gethash "metadata" created)))))
      (is (not (nth-value 1 (gethash "ownerReferences" (gethash "metadata" created)))))
      ;; A replacement that sends the null is decoded the same way.
      (setf (gethash "ownerReferences" (gethash "metadata" created)) 'null)
      (let ((replaced (check-core-status 200 "/api/v1/namespaces/default/configmaps/bare" :method :put
                                         :object created)))
        (is (not (nth-value 1 (gethash "ownerReferences" (gethash "metadata" replaced)))))))))

(test core-resource-json-patch-tests-values-case-sensitively-and-atomically
  (with-core-api (store path)
    (values path)
    (gr8s.resources::create-core-resource store "configmaps"
                               (core-fixture "ConfigMap" "settings" "data" (gr8s.resources::core-object "value" "lower")) "default")
    (let ((item "/api/v1/namespaces/default/configmaps/settings"))
      (check-core-status 422 item :method :patch :content-type "application/json-patch+json"
                         :object (vector (gr8s.resources::core-object "op" "replace" "path" "/data/value" "value" "changed")
                                         (gr8s.resources::core-object "op" "test" "path" "/data/value" "value" "CHANGED")))
      (is (string= "lower" (gethash "value" (gethash "data" (check-core-status 200 item)))))
      (check-core-status 200 item :method :patch :content-type "application/json-patch+json"
                         :object (vector (gr8s.resources::core-object "op" "test" "path" "/data/value" "value" "lower")
                                         (gr8s.resources::core-object "op" "add" "path" "/metadata/annotations" "value" (gr8s.resources::core-object))
                                         (gr8s.resources::core-object "op" "add" "path" "/metadata/annotations/test.io~1key" "value" "yes")))
      (let ((annotations (gethash "annotations" (gethash "metadata" (check-core-status 200 item)))))
        (is (string= "yes" (gethash "test.io/key" annotations)))))))

(test core-resource-http-dryrun-and-error-shapes
  (with-core-api (store path)
    (values store path)
    (let ((collection "/api/v1/namespaces/default/configmaps")
          (item "/api/v1/namespaces/default/configmaps/dry"))
      (check-core-status 201 (concatenate 'string collection "?dryRun=All")
                         :method :post :object (core-fixture "ConfigMap" "dry"))
      (check-core-status 404 item)
      (check-core-status 201 collection :method :post :object (core-fixture "ConfigMap" "dry"))
      (check-core-status 200 (concatenate 'string item "?dryRun=All") :method :delete)
      (check-core-status 200 item :method :delete :object (gr8s.resources::core-object "dryRun" #( "All")))
      (check-core-status 200 item)
      (let ((body (check-core-status 400 item :method :patch :content-type "application/apply-patch+yaml"
                                    :object (core-fixture "ConfigMap" "dry"))))
        (is (string= "Status" (gethash "kind" body)))
        (is (string= "Failure" (gethash "status" body)))
        (is (search "fieldManager is required" (gethash "message" body))))
      (let ((wrong (core-fixture "ConfigMap" "wrong")))
        (setf (gethash "namespace" (gethash "metadata" wrong)) "other")
        (check-core-status 400 collection :method :post :object wrong)))))

(test core-resource-http-accepts-kubernetes-protobuf-and-honors-binary-delete-dryrun
  (with-core-api (store path)
    (values store path)
    (let* ((metadata (core-test-protobuf '((1 "binary") (3 "default"))))
           (entry (core-test-protobuf '((1 "mode") (2 "protobuf"))))
           (input (core-test-protobuf-envelope "ConfigMap" (list (list 1 metadata) (list 2 entry))))
           (item "/api/v1/namespaces/default/configmaps/binary"))
      (let ((created (check-core-status 201 "/api/v1/namespaces/default/configmaps"
                                       :method :post :content-type "application/vnd.kubernetes.protobuf" :octets input)))
        (is (string= "protobuf" (gethash "mode" (gethash "data" created)))))
      (check-core-status 200 item :method :delete :content-type "application/vnd.kubernetes.protobuf"
                         :octets (core-test-protobuf-envelope "DeleteOptions" '((5 "All"))))
      (check-core-status 200 item)
      (check-core-status 400 item :method :delete :content-type "application/vnd.kubernetes.protobuf"
                         :octets (subseq input 0 5))
      (check-core-status 200 item))))

(test namespace-http-accepts-upstream-protobuf-with-generate-name
  (with-core-api (store path)
    (values store path)
    (let* ((label (core-test-protobuf '((1 "pod-security.kubernetes.io/enforce") (2 "privileged"))))
           (metadata (core-test-protobuf (list (list 2 "e2e-framework-") (list 11 label))))
           (input (core-test-protobuf-envelope "Namespace"
                    (list (list 1 metadata) (list 2 (core-test-protobuf nil))
                          (list 3 (core-test-protobuf nil)))))
           (created (check-core-status 201 "/api/v1/namespaces" :method :post
                      :content-type "application/vnd.kubernetes.protobuf" :octets input))
           (name (gethash "name" (gethash "metadata" created))))
      (is (uiop:string-prefix-p "e2e-framework-" name))
      (is (equal "Active" (gethash "phase" (gethash "status" created))))
      (check-core-status 200 (concatenate 'string "/api/v1/namespaces/" name)))))

(in-suite core-resource-http)

(test pod-http-accepts-typed-protobuf-with-go-zero-values
  (with-core-api (store path)
    (values path)
    (let* ((field-ref (core-test-protobuf '((1 "v1") (2 "metadata.name"))))
           (from (core-test-protobuf (list (list 1 field-ref))))
           (env (core-test-protobuf (list (list 1 "POD_NAME") (list 2 "") (list 3 from))))
           (container (core-test-protobuf (list (list 1 "main") (list 2 "web:v1")
                                               (list 3 "echo") (list 4 "") (list 5 "")
                                               (list 7 env) (list 8 #()) (list 13 "")
                                               (list 14 "") (list 16 0) (list 17 0) (list 18 0) (list 20 ""))))
           (spec (core-test-protobuf (list (list 2 container) (list 3 "") (list 6 "")
                                          (list 8 "") (list 9 "") (list 10 "")
                                          (list 11 0) (list 12 0) (list 13 0)
                                          (list 16 "") (list 17 "") (list 19 ""))))
           (input (core-test-protobuf-envelope "Pod" (list (list 1 (core-test-protobuf '((1 "wire-pod"))))
                                                           (list 2 spec) (list 3 #()))))
           (created (check-core-status 201 "/api/v1/namespaces/alpha/pods" :method :post
                        :content-type "application/vnd.kubernetes.protobuf" :octets input))
           (actual (gethash "spec" created))
           (main (aref (gethash "containers" actual) 0)))
      (is (equal "alpha" (gethash "namespace" (gethash "metadata" created))))
      (is (equal "wire-pod" (gethash "name" (gethash "metadata" created))))
      (is (equalp #("echo") (gethash "command" main)))
      (is (equalp #("" ) (gethash "args" main)))
      (is (equal "metadata.name" (gethash "fieldPath" (gethash "fieldRef" (gethash "valueFrom" (aref (gethash "env" main) 0))))))
      (is (= 1 (length (list-pods store "alpha"))))
      (check-core-status 400 "/api/v1/namespaces/alpha/pods" :method :post
                         :content-type "application/vnd.kubernetes.protobuf" :octets (subseq input 0 (1- (length input))))
      (check-core-status 400 "/api/v1/namespaces/alpha/pods" :method :post
                         :content-type "application/vnd.kubernetes.protobuf"
                         :octets (core-test-protobuf-envelope "ConfigMap" (list (list 1 #()))))
      (check-core-status 415 "/api/v1/namespaces/alpha/pods" :method :post
                         :content-type "text/plain" :octets input))))

(test pod-protobuf-retains-explicit-pointer-zero-and-unsupported-features
  (let* ((container (core-test-protobuf '((1 "main") (2 "web:v1"))))
         ;; hostUsers (37) is an explicit false here: with hostNetwork (11) set, upstream's
         ;; validateHostUsers (pkg/apis/core/validation/validation.go) forbids the Pod.
         (spec (core-test-protobuf (list (list 2 container) (list 21 0) (list 11 1) (list 37 0))))
         (input (core-test-protobuf-envelope "Pod" (list (list 1 (core-test-protobuf '((1 "unsupported")))) (list 2 spec))))
         (decoded (gr8s.resources::decode-core-resource-protobuf input "Pod")))
    (is (not (null (nth-value 1 (gethash "automountServiceAccountToken" (gethash "spec" decoded))))))
    (is (null (gethash "automountServiceAccountToken" (gethash "spec" decoded))))
    (is (not (null (nth-value 1 (gethash "hostUsers" (gethash "spec" decoded))))))
    (is (null (gethash "hostUsers" (gethash "spec" decoded))))
    (is (eq t (gethash "hostNetwork" (gethash "spec" decoded))))
    (with-core-api (store path)
      (values path)
      (check-core-status 422 "/api/v1/namespaces/alpha/pods" :method :post
                         :content-type "application/vnd.kubernetes.protobuf" :octets input)
      (is (null (list-pods store "alpha"))))))

(defun service-wire-fixture (name &key (target 0) (type ""))
  "Return a Kubernetes typed Service with Go's serialized zero fields."
  (let* ((target-message (core-test-protobuf (if (stringp target)
                                              (list (list 1 1) (list 2 0) (list 3 target))
                                              (list (list 1 0) (list 2 target) (list 3 "")))))
         (port (core-test-protobuf (list (list 1 "") (list 2 "") (list 3 8080) (list 4 target-message) (list 5 0))))
         (selector (core-test-protobuf '((1 "app") (2 ""))))
         (spec (core-test-protobuf (list (list 1 port) (list 2 selector) (list 3 "")
                                        (list 4 type) (list 7 "") (list 8 "") (list 10 "")
                                        (list 11 "") (list 12 0) (list 13 0))))
         (metadata (core-test-protobuf (list (list 1 name)))))
    (core-test-protobuf-envelope "Service" (list (list 1 metadata) (list 2 spec) (list 3 #())))))

(test service-http-accepts-typed-protobuf-with-allocation-and-port-defaults
  (with-core-api (store path)
    (values path)
    (let* ((input (service-wire-fixture "wire-service"))
           (created (check-core-status 201 "/api/v1/namespaces/alpha/services" :method :post
                                      :content-type "application/vnd.kubernetes.protobuf" :octets input))
           (actual (gethash "spec" created))
           (port (aref (gethash "ports" actual) 0)))
      (is (equal "ClusterIP" (gethash "type" actual)))
      (is (equal "None" (gethash "sessionAffinity" actual)))
      (is (equal "" (gethash "app" (gethash "selector" actual))))
      (is (not (null (gr8s.controllers::service-ip-index (gethash "clusterIP" actual)))))
      (is (= 8080 (gethash "targetPort" port)))
      (is (equal "TCP" (gethash "protocol" port)))
      (is (= 1 (length (gr8s.resources::list-core-resources store "services" "alpha"))))
      (check-core-status 400 "/api/v1/namespaces/alpha/services" :method :post
                         :content-type "application/vnd.kubernetes.protobuf" :octets (subseq input 0 5)))))

(test service-protobuf-retains-named-targets-and-unsupported-types
  (with-core-api (store path)
    (values path)
    (let* ((input (service-wire-fixture "named-service" :target "http"))
           (created (check-core-status 201 "/api/v1/namespaces/alpha/services" :method :post
                                      :content-type "application/vnd.kubernetes.protobuf" :octets input))
           (port (aref (gethash "ports" (gethash "spec" created)) 0)))
      (is (equal "http" (gethash "targetPort" port)))
      (check-core-status 422 "/api/v1/namespaces/alpha/services" :method :post
                         :content-type "application/vnd.kubernetes.protobuf"
                         :octets (service-wire-fixture "bogus" :type "Bogus"))
      (is (= 1 (length (gr8s.resources::list-core-resources store "services" "alpha"))))
      (let ((node-port (check-core-status 201 "/api/v1/namespaces/alpha/services" :method :post
                                          :content-type "application/vnd.kubernetes.protobuf"
                                          :octets (service-wire-fixture "nodeport" :type "NodePort"))))
        (is (integerp (gethash "nodePort" (aref (gethash "ports" (gethash "spec" node-port)) 0))))))))

(in-suite gr8s)

(test health-endpoints-list-their-checks-as-upstream-does
  (with-core-api (store path)
    (values store path)
    (flet ((fetch (path)
             (multiple-value-bind (body status) (drakma:http-request (core-api-url path))
               (values (if (stringp body) body (flexi-streams:octets-to-string body :external-format :utf-8)) status))))
      (is (equal "ok" (fetch "/livez")))
      (dolist (endpoint '("healthz" "livez" "readyz"))
        (let ((body (fetch (format nil "/~A?verbose=1" endpoint))))
          (dolist (line '("[+]ping ok" "[+]etcd ok" "[+]poststarthook/crd-informer-synced ok" "[+]autoregister-completion ok"))
            (is (search line body) "~A lacks ~A" endpoint line))
          (is (search (format nil "~A check passed" endpoint) body))))
      (is (search "[+]informer-sync ok" (fetch "/readyz?verbose=1")))
      (is (search "[+]etcd excluded: ok" (fetch "/readyz?verbose=1&exclude=etcd")))
      (is (equal "ok" (fetch "/livez/poststarthook/start-apiextensions-controllers")))
      (is (= 404 (nth-value 1 (fetch "/readyz/no-such-check")))))))

(test request-timeouts-must-be-go-durations
  (with-core-api (store path)
    (values store path)
    (let ((status (check-core-status 400 "/version" :parameters '(("timeout" . "invalid")))))
      (is (search "invalid timeout specified in the request URL" (gethash "message" status))))
    (check-core-status 200 "/version" :parameters '(("timeout" . "3m")))
    (check-core-status 200 "/version" :parameters '(("timeout" . "0s")))))

(test discovery-storage-version-hashes-match-upstream
  ;; base64 of the first eight bytes of SHA-256 over group/version/kind, core for the empty group.
  (is (equal "c5X+1R4so64=" (gr8s.apiserver::storage-version-hash "" "v1" "Pod")))
  (is (equal "EdX2FP+L0js=" (gr8s.apiserver::storage-version-hash "stable.example.com" "v1" "CronTab"))))

(test openapi-v3-documents-survive-a-spec3-round-trip
  ;; kube-openapi omits empty parameters and properties, so publishing them breaks DeepEqual after a round trip.
  (let ((document (com.inuoe.jzon:parse
                   "{\"paths\":{\"/apis/x/v1/things\":{\"parameters\":[],\"get\":{\"parameters\":[{\"name\":\"a\"}]}}},
                     \"components\":{\"schemas\":{\"T\":{\"type\":\"object\",\"properties\":{\"status\":{\"type\":\"object\",\"properties\":{}}}}}}}")))
    (gr8s.apiserver::openapi-v3-drop-empty-fields document)
    (is (equal "{\"paths\":{\"/apis/x/v1/things\":{\"get\":{\"parameters\":[{\"name\":\"a\"}]}}},\"components\":{\"schemas\":{\"T\":{\"type\":\"object\",\"properties\":{\"status\":{\"type\":\"object\"}}}}}}"
               (com.inuoe.jzon:stringify document))))
  (with-core-api (store path)
    (values store path)
    (let ((text (drakma:http-request (core-api-url "/openapi/v3/apis/rbac.authorization.k8s.io/v1"))))
      (setf text (if (stringp text) text (flexi-streams:octets-to-string text :external-format :utf-8)))
      (is (not (search "\"parameters\":[]" text))))))

(test lists-and-bookmarks-take-upstream-shapes
  ;; A built-in list's items carry no apiVersion or kind, so a typed client decodes them as
  ;; it decodes a single object; the list itself is left as it was.
  (let* ((item (gr8s.resources::core-object "apiVersion" "v1" "kind" "Secret" "metadata" (gr8s.resources::core-object "name" "a")))
         (list (gr8s.resources::core-object "apiVersion" "v1" "kind" "SecretList" "items" (vector item)))
         (shown (gr8s.apiserver::list-items-without-type-meta list)))
    (is (null (gethash "kind" (aref (gethash "items" shown) 0))))
    (is (equal "a" (gethash "name" (gethash "metadata" (aref (gethash "items" shown) 0)))))
    (is (equal "Secret" (gethash "kind" item)))
    ;; Custom resource lists keep them, as upstream's unstructured encoding does.
    (let ((gr8s.resources::*crd-view-definition* (gr8s.resources::core-object)))
      (is (eq list (gr8s.apiserver::list-items-without-type-meta list)))))
  ;; A watch's bookmark becomes a one-row Table when Tables were asked for.
  (let* ((bookmark (gr8s.resources::core-object "apiVersion" "v1" "kind" "Secret"
                                      "metadata" (gr8s.resources::core-object "resourceVersion" "7"
                                                                    "annotations" (gr8s.resources::core-object "k8s.io/initial-events-end" "true"))))
         (gr8s.apiserver::*table-api-version* "meta.k8s.io/v1"))
    (let ((table (let ((gr8s.apiserver::*table-request* :table)) (gr8s.apiserver::watch-bookmark-representation bookmark))))
      (is (equal "Table" (gethash "kind" table)))
      (is (= 1 (length (gethash "rows" table))))
      (is (eq bookmark (gethash "object" (aref (gethash "rows" table) 0)))))
    (is (equal "PartialObjectMetadata"
               (gethash "kind" (let ((gr8s.apiserver::*table-request* :partial)) (gr8s.apiserver::watch-bookmark-representation bookmark)))))
    (is (eq bookmark (let ((gr8s.apiserver::*table-request* nil)) (gr8s.apiserver::watch-bookmark-representation bookmark))))))

(test core-resource-json-patch-bounds-operations-and-copies
  "podster-wdky: a JSON Patch could double the object with each copy, and had no cap on
operations, so one request under the body limit made the server build gigabytes. As
Kubernetes does, a patch has at most 10000 operations (413), and what its copies add up
to may not pass the request body limit (422)."
  (let ((object (gr8s.resources::core-object
                 "data" (gr8s.resources::core-object "seed" (make-string 1024 :initial-element #\x)))))
    ;; Sixteen copies of /data into itself would make it 64 MiB.
    (handler-case
        (progn
          (gr8s.apiserver::apply-core-json-patch
           object (coerce (loop for i below 16
                                collect (gr8s.resources::core-object "op" "copy" "from" "/data"
                                                                     "path" (format nil "/data/c~D" i)))
                          'vector))
          (fail "sixteen doubling copies were applied"))
      (gr8s.model::kubernetes-error (condition)
        (is (= 422 (gr8s.model::kubernetes-error-status-code condition)))))
    (handler-case
        (progn
          (gr8s.apiserver::apply-core-json-patch
           object (make-array 10001 :initial-element (gr8s.resources::core-object "op" "test" "path" "/data/seed"
                                                                                  "value" (make-string 1024 :initial-element #\x))))
          (fail "10001 operations were applied"))
      (gr8s.model::kubernetes-error (condition)
        (is (= 413 (gr8s.model::kubernetes-error-status-code condition)))))))
