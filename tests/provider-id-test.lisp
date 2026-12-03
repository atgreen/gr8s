;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; A Node's spec.providerID (work item C5).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defparameter +test-provider-id+ "aws:///us-east-1a/i-0123456789abcdef0")

(test an-agents-provider-id-is-recorded-once-and-survives-restart
  (with-temporary-store (store path)
    (gr8s.controllers::register-node
     store (gr8s.model::make-node-record :id "w" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (is (null (gr8s.controllers::record-node-provider-id store "worker-a" "")))
    (is (equal +test-provider-id+
               (gr8s.controllers::record-node-provider-id store "worker-a" +test-provider-id+)))
    (is (equal +test-provider-id+
               (gr8s.controllers::record-node-provider-id store "worker-a" "aws:///us-east-1b/i-other"))
        "a different ID reported later is ignored")
    (is (equal +test-provider-id+
               (gethash "providerID" (gethash "spec" (gr8s.resources::node-api-object
                                                      (gr8s.controllers::get-node store "worker-a"))))))
    (is (equal +test-provider-id+
               (gr8s.model::node-record-provider-id
                (gr8s.controllers::get-node (open-store path) "worker-a"))))))

(test node-provider-id-is-set-once-through-the-api-as-upstream-validates
  (with-core-api (store directory)
    (values store directory)
    (flet ((node (name &optional provider-id)
             (check-core-status 201 "/api/v1/nodes" :method :post
               :object (gr8s.resources::core-object
                        "apiVersion" "v1" "kind" "Node"
                        "metadata" (gr8s.resources::core-object "name" name)
                        "spec" (if provider-id
                                   (gr8s.resources::core-object "providerID" provider-id)
                                   (gr8s.resources::core-object)))))
           (put-provider-id (name value expected)
             (let ((object (check-core-status 200 (format nil "/api/v1/nodes/~A" name))))
               (if value
                   (setf (gethash "providerID" (gethash "spec" object)) value)
                   (remhash "providerID" (gethash "spec" object)))
               (check-core-status expected (format nil "/api/v1/nodes/~A" name)
                                  :method :put :object object))))
      (is (equal +test-provider-id+
                 (gethash "providerID" (gethash "spec" (node "with-id" +test-provider-id+)))))
      (node "without-id")
      (let ((refused (put-provider-id "with-id" "aws:///us-east-1b/i-other" 422)))
        (is (search "spec.providerID: Invalid value: null: field cannot be modified once set"
                    (gethash "message" refused))))
      (let ((refused (put-provider-id "with-id" nil 422)))
        (is (search "spec.providerID: Invalid value: null: field cannot be cleared once set"
                    (gethash "message" refused))))
      (put-provider-id "with-id" +test-provider-id+ 200)
      (is (equal +test-provider-id+
                 (gethash "providerID" (gethash "spec" (put-provider-id "without-id" +test-provider-id+ 200))))
          "a Node without one may be given one"))))

(test provider-id-option-and-hello-field
  (is (equal +test-provider-id+
             (getf (parse-cli-options (list "serve" "--provider-id" +test-provider-id+))
                   :provider-id)))
  (is (equal +test-provider-id+ (gr8s.server::parse-provider-id +test-provider-id+)))
  (dolist (bad (list "" "has space" (make-string 1025 :initial-element #\a)))
    (signals error (gr8s.server::parse-provider-id bad)))
  (let* ((hello (make-instance 'gr8s.node.v1::node-hello :node-name "w" :provider-id +test-provider-id+))
         (parsed (ag-proto:deserialize-from-bytes 'gr8s.node.v1::node-hello
                                                  (ag-proto:serialize-to-bytes hello))))
    (is (equal +test-provider-id+ (slot-value parsed 'gr8s.node.v1::provider-id))))
  (is (equal "" (slot-value (make-instance 'gr8s.node.v1::node-hello :node-name "w")
                            'gr8s.node.v1::provider-id))
      "an agent that doesn't say sends the empty string"))

(test an-agent-reports-its-provider-id-in-its-hello
  (with-temporary-store (store path)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" path)))
           (server (gr8s.apiserver::start-node-grpc-server
                    store :host "127.0.0.1" :port 0 :pki pki
                    :cluster-pod-cidr "10.96.0.0/12" :node-prefix 20))
           (port (gr8s.apiserver::node-grpc-server-port server))
           (directory (merge-pathnames "worker-p/" path)))
      (unwind-protect
           (progn
             (setf (gethash "worker-p" gr8s.agent::*agent-provider-ids*) +test-provider-id+)
             (gr8s.agent::enroll-node-over-grpc
              "127.0.0.1" port "worker-p" (gr8s.security::create-join-token pki "worker-p")
              (gr8s.security::cluster-pki-ca-fingerprint pki)
              (merge-pathnames "node.key" directory) (merge-pathnames "node.crt" directory)
              (merge-pathnames "ca.crt" directory))
             (gr8s.apiserver::publish-node-desired-state server "worker-p" (empty-desired-snapshot))
             (gr8s.agent::run-node-session
              "127.0.0.1" port "worker-p" (merge-pathnames "identity.json" directory)
              (lambda (snapshot) (declare (ignore snapshot)))
              :ca-certificate-path (merge-pathnames "ca.crt" directory)
              :certificate-path (merge-pathnames "node.crt" directory)
              :private-key-path (merge-pathnames "node.key" directory)
              :max-sessions 1 :reconnect-delay 0.01)
             (is (equal +test-provider-id+
                        (gr8s.model::node-record-provider-id (gr8s.controllers::get-node store "worker-p")))))
        (remhash "worker-p" gr8s.agent::*agent-provider-ids*)
        (gr8s.apiserver::stop-node-grpc-server server)))))

(defun fake-instance-metadata (answers)
  "A metadata fetch answering ANSWERS, a list of (METHOD PATH BODY &key HEADERS REQUIRE),
   where REQUIRE is a request header (name . value) the answer insists on. Anything
   else gets no answer, as from an unreachable service."
  (lambda (method path headers)
    (let ((answer (find-if (lambda (answer)
                             (and (eq method (first answer)) (equal path (second answer))))
                           answers)))
      (when answer
        (destructuring-bind (method path body &key response-headers require) answer
          (declare (ignore method path))
          (if (and require (not (equal (cdr require) (cdr (assoc (car require) headers :test #'equal)))))
              (values "denied" 401 nil)
              (values body 200 response-headers)))))))

(test provider-id-auto-reads-each-clouds-instance-metadata
  (flet ((resolve (answers)
           (gr8s.agent::provider-id-from-instance-metadata
            :fetch (fake-instance-metadata answers) :attempts 1 :delay 0)))
    (let ((token '("X-aws-ec2-metadata-token" . "tok")))
      (is (equal "aws:///us-east-1a/i-0123456789abcdef0"
                 (resolve `((:put "/latest/api/token" "tok"
                             :require ("X-aws-ec2-metadata-token-ttl-seconds" . "60"))
                            (:get "/latest/meta-data/placement/availability-zone" "us-east-1a"
                             :require ,token)
                            (:get "/latest/meta-data/instance-id" "i-0123456789abcdef0"
                             :require ,token))))
          "AWS IMDSv2, as CAPA's GenerateProviderID formats it"))
    (is (equal "azure:///subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachines/vm-0"
               (resolve '((:get "/metadata/instance/compute?api-version=2021-02-01"
                           "{\"resourceId\":\"/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachines/vm-0\"}"
                           :require ("Metadata" . "true")))))
        "Azure: azure:// and the VM's resource ID, as CAPZ does")
    (let ((google '((:metadata-flavor . "Google"))))
      (is (equal "gce://my-project/us-central1-a/vm-1"
                 (resolve `((:get "/computeMetadata/v1/project/project-id" "my-project"
                             :response-headers ,google :require ("Metadata-Flavor" . "Google"))
                            (:get "/computeMetadata/v1/instance/zone" "projects/123/zones/us-central1-a"
                             :response-headers ,google :require ("Metadata-Flavor" . "Google"))
                            (:get "/computeMetadata/v1/instance/name" "vm-1"
                             :response-headers ,google :require ("Metadata-Flavor" . "Google")))))
          "GCE, as CAPG does, keeping only the zone's last part"))
    (signals error
      (resolve '((:get "/computeMetadata/v1/project/project-id" "p")
                 (:get "/computeMetadata/v1/instance/zone" "z")
                 (:get "/computeMetadata/v1/instance/name" "n")))
      "a server that doesn't echo Metadata-Flavor: Google isn't GCE's")
    (signals error (resolve nil) "nothing answered")
    (is (equal "auto" (gr8s.server::parse-provider-id "auto")))))
