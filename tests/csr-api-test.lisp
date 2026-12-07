;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Exercise real CSR HTTP strategies and durable state with independently
;;;; generated cryptographic requests. Verify JSON/protobuf inputs, immutable
;;;; actor/spec fields, status/approval isolation, watches, finalizers and
;;;; actual built-in issuance through the cluster CA without autoapproval.

(in-package #:gr8s/tests)
(def-suite csr-apis :in gr8s)
(in-suite csr-apis)

(test csr-kubelet-policy-uses-the-last-signed-common-name
  (with-temporary-store (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory))))
      (loop for (subject expected-name eligible) in
            '(("/CN=ordinary-first/CN=system:node:last-node/O=system:nodes" "system:node:last-node" t)
              ("/CN=system:node:first-node/CN=ordinary-last/O=system:nodes" "ordinary-last" nil))
            for index from 0
            for name = (format nil "multi-cn-~D" index)
            for request = (csr-crypto-fixture directory "ec" :subject subject :sans nil)
            for parsed = (gr8s.security::parse-and-verify-certificate-request request)
            for fixture = (csr-fixture request :name name :signer "kubernetes.io/kube-apiserver-client-kubelet"
                                       :usages #("digital signature" "client auth"))
            do (is (equal expected-name (gr8s.security::csr-subject-common-name (gr8s.security::parsed-certificate-request-subject parsed))))
               (is (eq eligible (null (gr8s.resources::csr-signer-policy-failure parsed (gethash "spec" fixture)))))
               (gr8s.resources::create-core-resource store "certificatesigningrequests" fixture nil)
               (approve-csr-fixture store name)
               (gr8s.resources::reconcile-certificate-signing-requests store pki)
               (let ((status (gethash "status" (gr8s.resources::get-core-resource store "certificatesigningrequests" nil name))))
                 (if eligible
                     (let ((certificate (gr8s.security::certificate-from-pem
                                          (trivial-utf-8:utf-8-bytes-to-string
                                            (gr8s.resources::core-base64-bytes (gethash "certificate" status) "certificate")))))
                       (is (equal expected-name (gr8s.security::csr-subject-common-name (pure-tls::x509-certificate-subject certificate)))))
                     (is-true (gr8s.resources::csr-condition status "Failed"))))))))

(defun csr-fixture (request &key (name "example-csr") (signer "example.test/custom") (usages #("digital signature" "key encipherment" "server auth")))
  "Build a typed request around actual PKCS#10 PEM bytes."
  (gr8s.resources::core-object "apiVersion" "certificates.k8s.io/v1" "kind" "CertificateSigningRequest"
    "metadata" (gr8s.resources::core-object "name" name)
    "spec" (gr8s.resources::core-object "request" (ag-grpc:base64-encode request) "signerName" signer "expirationSeconds" 3600 "usages" usages)))

(defvar *csr-api-port* nil "The kernel-assigned port of the current WITH-CSR-API server.")

(defmacro with-csr-api ((store directory) &body body)
  "Run focused CSR HTTP tests on a kernel-assigned port of their own."
  `(with-temporary-store (,store ,directory)
     (let* ((server (start-server :address "127.0.0.1" :port 0 :store ,store :runtime (make-fake-runtime)))
            (*csr-api-port* (hunchentoot:acceptor-port server)))
       (unwind-protect (progn ,@body) (stop-server server)))))

(defun csr-api-request (code path &key (method :get) object text bytes (content-type "application/json") headers)
  "Make an actual request and check the precise HTTP code without hiding response details."
  (multiple-value-bind (body status response-headers)
      (drakma:http-request (format nil "http://127.0.0.1:~D~A" *csr-api-port* path) :method method :content-type content-type
                          :additional-headers headers :content (or bytes text (when object (com.inuoe.jzon:stringify object))))
    (is (= code status) "~A returned ~D: ~A" path status body)
    (values (com.inuoe.jzon:parse body) response-headers)))

(test csr-http-create-update-status-approval-and-durable-custom-signer
  (with-csr-api (store directory)
    (let* ((request (csr-crypto-fixture directory "ec"))
           (fixture (csr-fixture request))
           (collection "/apis/certificates.k8s.io/v1/certificatesigningrequests")
           (item (concatenate 'string collection "/example-csr")))
      (setf (gethash "username" (gethash "spec" fixture)) "forged-admin"
            (gethash "uid" (gethash "spec" fixture)) "forged-uid"
            (gethash "status" fixture) (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Approved" "status" "True"))))
      (let* ((created (csr-api-request 201 collection :method :post :object fixture))
             (uid (gethash "uid" (gethash "metadata" created)))
             (spec (gr8s.resources::copy-core-object (gethash "spec" created))))
        (is (equal "system:anonymous" (gethash "username" spec)))
        (is-false (gethash "uid" spec))
        (is (= 0 (length (gethash "conditions" (gethash "status" created)))))
        (setf (gethash "spec" created) (gr8s.resources::core-object "request" "forged")
              (gethash "status" created) (gr8s.resources::core-object "certificate" "forged")
              ;; A real change, so the next PUT's revision is stale: with only the ignored spec and
              ;; status the update changes nothing, and upstream's GuaranteedUpdate
              ;; (k8s.io/apiserver pkg/storage/etcd3/store.go) keeps the revision.
              (gethash "labels" (gethash "metadata" created)) (gr8s.resources::core-object "changed" "yes"))
        (let ((updated (csr-api-request 200 item :method :put :object created)))
          (is (gr8s.apiserver::core-json-equal-p spec (gethash "spec" updated)))
          (is-false (gethash "certificate" (gethash "status" updated))))
        (csr-api-request 409 item :method :put :object created)
        (let ((unconditional (csr-api-request 200 item)))
          (remhash "resourceVersion" (gethash "metadata" unconditional))
          (csr-api-request 200 item :method :put :object unconditional))
        (csr-api-request 422 (concatenate 'string item "/status") :method :patch :content-type "application/merge-patch+json"
                         :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Approved" "status" "True")))))
        (let* ((approved (csr-api-request 200 (concatenate 'string item "/approval") :method :patch :content-type "application/merge-patch+json"
                             :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "annotations" (gr8s.resources::core-object "approval" "actual"))
                                      "status" (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Approved" "status" "True"))))))
               (condition (aref (gethash "conditions" (gethash "status" approved)) 0)))
          (is-true (gethash "lastUpdateTime" condition)) (is-true (gethash "lastTransitionTime" condition))
          (csr-api-request 422 (concatenate 'string item "/approval") :method :patch :content-type "application/merge-patch+json"
                           :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "conditions" #())))
          (csr-api-request 422 (concatenate 'string item "/approval") :method :patch :content-type "application/merge-patch+json"
                           :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "conditions" (vector condition (gr8s.resources::core-object "type" "Denied" "status" "True"))))))
        (let* ((certificate (ag-grpc:base64-encode (csr-crypto-fixture directory "rsa" :certificate t)))
               (signed (csr-api-request 200 (concatenate 'string item "/status") :method :patch :content-type "application/merge-patch+json"
                                :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "certificate" certificate)))))
          (is (equal certificate (gethash "certificate" (gethash "status" signed))))
          (csr-api-request 422 (concatenate 'string item "/status") :method :patch :content-type "application/merge-patch+json"
                           :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "certificate" ""))))
        (let ((reopened (gr8s.resources::get-core-resource (open-store directory) "certificatesigningrequests" nil "example-csr")))
          (is (equal uid (gethash "uid" (gethash "metadata" reopened))))
          (is-true (gethash "certificate" (gethash "status" reopened))))))))

(test csr-typed-protobuf-discovery-signer-selector-and-finalizer-deletion
  (with-csr-api (store directory)
    (let* ((request (csr-crypto-fixture directory "rsa"))
           (metadata (core-test-protobuf '((1 "Wire-CSR") (2 "") (3 "") (5 "") (6 "") (7 0))))
           (spec (core-test-protobuf (list (list 1 request) (list 2 "forged") (list 5 "digital signature")
                                           (list 5 "server auth") (list 7 "example.test/wire") (list 8 3600))))
           (wire (core-test-protobuf-envelope "CertificateSigningRequest" (list (list 1 metadata) (list 2 spec)) "certificates.k8s.io/v1"))
           (collection "/apis/certificates.k8s.io/v1/certificatesigningrequests")
           (created (csr-api-request 201 collection :method :post :bytes wire :content-type "application/vnd.kubernetes.protobuf")))
      (is (equal "Wire-CSR" (gethash "name" (gethash "metadata" created))))
      (csr-api-request 200 "/apis/certificates.k8s.io")
      (let ((resources (gethash "resources" (csr-api-request 200 "/apis/certificates.k8s.io/v1"))))
        ;; certificatesigningrequests (+/approval, +/status), and the GA
        ;; ClusterTrustBundle and PodCertificateRequest (+/status), all under
        ;; certificates.k8s.io/v1 as Kubernetes 1.37 serves them.
        (is (= 6 (length resources)))
        (is (find "clustertrustbundles" resources :test #'equal
                  :key (lambda (r) (gethash "name" r)))))
      (let ((listed (csr-api-request 200 (concatenate 'string collection "?fieldSelector=spec.signerName=example.test/wire"))))
        (is (= 1 (length (gethash "items" listed)))))
      (setf (gethash "finalizers" (gethash "metadata" created)) #("example.test/retain"))
      (csr-api-request 200 (concatenate 'string collection "/Wire-CSR") :method :put :object created)
      (csr-api-request 200 (concatenate 'string collection "?fieldSelector=spec.signerName=example.test/wire") :method :delete)
      (let ((deleting (csr-api-request 200 (concatenate 'string collection "/Wire-CSR"))))
        (is-true (gethash "deletionTimestamp" (gethash "metadata" deleting))))
      (let ((reopened (open-store directory)))
        (is-true (gethash "deletionTimestamp" (gethash "metadata" (gr8s.resources::get-core-resource reopened "certificatesigningrequests" nil "Wire-CSR")))))
      (csr-api-request 200 (concatenate 'string collection "/Wire-CSR") :method :patch :content-type "application/merge-patch+json"
                       :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "finalizers" #())))
      (csr-api-request 404 (concatenate 'string collection "/Wire-CSR")))))

(test csr-unknown-and-duplicate-fields-use-real-strict-and-warning-behavior
  (with-csr-api (store directory)
    (values store)
    (let* ((request (csr-crypto-fixture directory "ec"))
           (fixture (csr-fixture request))
           (collection "/apis/certificates.k8s.io/v1/certificatesigningrequests"))
      (setf (gethash "unknown" (gethash "spec" fixture)) t)
      (csr-api-request 400 (concatenate 'string collection "?fieldValidation=Strict") :method :post :object fixture)
      (multiple-value-bind (created headers)
          (csr-api-request 201 (concatenate 'string collection "?fieldValidation=Warn") :method :post :object fixture)
        (is-false (gethash "unknown" (gethash "spec" created)))
        (is-true (cdr (assoc :warning headers))))
      (let ((text (com.inuoe.jzon:stringify (csr-fixture request :name "duplicate-csr"))))
        (setf text (concatenate 'string "{\"kind\":\"Bogus\"," (subseq text 1)))
        (csr-api-request 400 (concatenate 'string collection "?fieldValidation=Strict") :method :post :text text)))))

(test approved-built-in-client-signing-is-real-and-custom-signers-remain-pending
  (with-temporary-store (store directory)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "ca/" directory)))
           (request (csr-crypto-fixture directory "ec"))
           (object (gr8s.resources::create-core-resource store "certificatesigningrequests"
                     (csr-fixture request :signer "kubernetes.io/kube-apiserver-client" :usages #("digital signature" "client auth")) nil)))
      (gr8s.resources::reconcile-certificate-signing-requests store pki)
      (is-false (gethash "certificate" (gethash "status" (gr8s.resources::get-core-resource store "certificatesigningrequests" nil "example-csr"))))
      (let ((gr8s.resources::*csr-write-path* :approval))
        (setf object (gr8s.resources::update-core-resource store "certificatesigningrequests" nil "example-csr"
                         (lambda (old) (setf (gethash "status" old) (gr8s.resources::core-object "conditions" (vector (gr8s.resources::core-object "type" "Approved" "status" "True")))) old))))
      (gr8s.resources::reconcile-certificate-signing-requests (open-store directory) pki)
      (let* ((issued (gr8s.resources::get-core-resource (open-store directory) "certificatesigningrequests" nil "example-csr"))
             (certificate (gr8s.resources::core-base64-bytes (gethash "certificate" (gethash "status" issued)) "certificate"))
             (parsed (pure-tls:parse-certificate (cdar (gr8s.security::csr-pem-blocks certificate))))
             (path (merge-pathnames "issued.pem" directory)))
        (is-true (pure-tls::verify-certificate-signature parsed (gr8s.security::cluster-pki-ca-certificate pki)))
        (is-false (pure-tls::certificate-is-ca-p parsed))
        (is (equal '("fixture.example") (pure-tls:certificate-subject-common-names parsed)))
        (is (= 2 (length (pure-tls::x509-extension-value (find :subject-alt-name (pure-tls::x509-certificate-extensions parsed) :key #'pure-tls::x509-extension-oid)))))
        (with-open-file (out path :direction :output :if-exists :supersede :element-type '(unsigned-byte 8)) (write-sequence certificate out))
        (is (search "OK" (uiop:run-program (list "openssl" "verify" "-CAfile" (namestring (gr8s.security::cluster-pki-ca-certificate-path pki)) (namestring path)) :output :string :error-output :string)))))))

(defun approve-csr-fixture (store name &optional (decision "Approved"))
  "Record an explicit real approval or denial through the API update strategy."
  (let ((gr8s.resources::*csr-write-path* :approval))
    (gr8s.resources::update-core-resource store "certificatesigningrequests" nil name
      (lambda (old)
        (setf (gethash "conditions" (gethash "status" old))
              (vector (gr8s.resources::core-object "type" decision "status" "True" "reason" "ExplicitTestDecision"))) old))))

(test kubelet-signer-policies-denial-failure-and-custom-pending-are-truthful
  (with-temporary-store (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "ca/" directory))))
      (dolist (case '(("node-client" "kubernetes.io/kube-apiserver-client-kubelet" nil #("digital signature" "client auth") t)
                      ("node-serving" "kubernetes.io/kubelet-serving" "DNS:worker.example,IP:127.0.0.1" #("digital signature" "server auth") t)
                      ("bad-node-client-san" "kubernetes.io/kube-apiserver-client-kubelet" "DNS:not-allowed.example" #("digital signature" "client auth") nil)
                      ("bad-node-serving-email" "kubernetes.io/kubelet-serving" "DNS:worker.example,email:worker@example.test" #("digital signature" "server auth") nil)))
        (destructuring-bind (name signer sans usages allowed) case
          (let* ((request (csr-crypto-fixture directory "ec" :subject "/CN=system:node:worker/O=system:nodes" :sans sans))
                 (object (gr8s.resources::create-core-resource store "certificatesigningrequests" (csr-fixture request :name name :signer signer :usages usages) nil)))
            (approve-csr-fixture store name)
            (gr8s.resources::reconcile-certificate-signing-requests store pki)
            (setf object (gr8s.resources::get-core-resource store "certificatesigningrequests" nil name))
            (if allowed
                (let* ((data (gr8s.resources::core-base64-bytes (gethash "certificate" (gethash "status" object)) "certificate"))
                       (certificate (pure-tls:parse-certificate (cdar (gr8s.security::csr-pem-blocks data))))
                       (request-info (gr8s.security::parse-and-verify-certificate-request request)))
                  (is-true (pure-tls::verify-certificate-signature certificate (gr8s.security::cluster-pki-ca-certificate pki)))
                  (is (equalp (gr8s.security::parsed-certificate-request-spki request-info) (pure-tls::x509-certificate-subject-public-key-info certificate)))
                  (is (equal '("system:node:worker") (pure-tls:certificate-subject-common-names certificate))))
                (progn (is-false (gethash "certificate" (gethash "status" object)))
                       (is-true (gr8s.resources::csr-true-condition-p object "Failed"))
                       (is (equal "SignerValidationFailure" (gethash "reason" (gr8s.resources::csr-condition (gethash "status" object) "Failed")))))))))
      (dolist (name '("denied-client" "custom-pending"))
        (gr8s.resources::create-core-resource store "certificatesigningrequests"
          (csr-fixture (csr-crypto-fixture directory "ec") :name name
                       :signer (if (equal name "denied-client") "kubernetes.io/kube-apiserver-client" "example.test/custom")
                       :usages #("digital signature" "client auth")) nil)
        (approve-csr-fixture store name (if (equal name "denied-client") "Denied" "Approved")))
      (gr8s.resources::reconcile-certificate-signing-requests store pki)
      (dolist (name '("denied-client" "custom-pending"))
        (let ((object (gr8s.resources::get-core-resource store "certificatesigningrequests" nil name)))
          (is-false (gethash "certificate" (gethash "status" object)))
          (is-false (gr8s.resources::csr-true-condition-p object "Failed")))))))

(test csr-actors-use-live-credential-uids-and-signer-approval-requires-extra-rbac
  (with-csr-api (store directory)
    (let* ((account (service-account-test-store store))
           (credential (gr8s.resources::ensure-service-account-credential store "alpha" "reader"))
           (token (service-account-test-token credential))
           (identity (gr8s.resources::authenticate-service-account-token store token))
           (fixture (csr-fixture (csr-crypto-fixture directory "ec")))
           (collection "/apis/certificates.k8s.io/v1/certificatesigningrequests"))
      (setf (gethash "username" (gethash "spec" fixture)) "forged-user"
            (gethash "groups" (gethash "spec" fixture)) #("system:masters"))
      (let ((created (csr-api-request 201 collection :method :post :object fixture
                      :headers (list (cons "Authorization" (concatenate 'string "Bearer " token)) (cons "Impersonate-User" "forged-user")))))
        (is (equal "system:serviceaccount:alpha:reader" (gethash "username" (gethash "spec" created))))
        (is (equal (gethash "uid" (gethash "metadata" account)) (gethash "uid" (gethash "spec" created))))
        (is (equalp #("system:serviceaccounts" "system:serviceaccounts:alpha" "system:authenticated") (gethash "groups" (gethash "spec" created)))))
      (signals kubernetes-error (gr8s.apiserver::csr-authorize-signer store identity "example.test/custom" "approve"))
      (gr8s.resources::create-core-resource store "clusterroles"
        (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "csr-approver") "rules"
          (vector (gr8s.resources::core-object "apiGroups" #("certificates.k8s.io") "resources" #("signers") "verbs" #("approve") "resourceNames" #("example.test/*")))) nil)
      (gr8s.resources::create-core-resource store "clusterrolebindings"
        (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "csr-approver")
          "subjects" (vector (gr8s.resources::core-object "kind" "ServiceAccount" "name" "reader" "namespace" "alpha"))
          "roleRef" (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "ClusterRole" "name" "csr-approver")) nil)
      (finishes (gr8s.apiserver::csr-authorize-signer store identity "example.test/custom" "approve"))
      (signals kubernetes-error (gr8s.apiserver::csr-authorize-signer store identity "other.test/custom" "approve"))
      (signals kubernetes-error (gr8s.apiserver::csr-authorize-signer store identity "example.test/custom" "sign")))))

(test csr-failed-persistence-rolls-back-approval-and-signing-state
  (with-temporary-store (store directory)
    (let* ((request (csr-crypto-fixture directory "ec"))
           (created (gr8s.resources::create-core-resource store "certificatesigningrequests" (csr-fixture request) nil))
           (revision (gr8s.store::pod-store-resource-revision store)))
      (with-failing-core-writes ("forced failed durable write")
        (signals error (approve-csr-fixture store "example-csr")))
      (is (= revision (gr8s.store::pod-store-resource-revision store)))
      (is (gr8s.apiserver::core-json-equal-p created (gr8s.resources::get-core-resource store "certificatesigningrequests" nil "example-csr")))
      (is (gr8s.apiserver::core-json-equal-p created (gr8s.resources::get-core-resource (open-store directory) "certificatesigningrequests" nil "example-csr"))))))

(test client-signer-subject-restriction-recognizes-bmp-encoded-masters-group
  (with-csr-api (store directory)
    (values store)
    (let* ((request (csr-crypto-fixture directory "rsa"))
           (rewritten
             (rewrite-and-resign-rsa-csr request directory
               (lambda (info)
                 (let* ((text "system:masters")
                        (bmp (make-array (+ 2 (* 2 (length text))) :element-type '(unsigned-byte 8) :initial-element 0)))
                   (loop for character across text for index from 1 by 2 do (setf (aref bmp index) (char-code character)))
                   (pure-tls/acme::encode-sequence
                    (pure-tls::asn1-node-raw-bytes (first info))
                    (pure-tls/acme::encode-sequence (pure-tls/acme::encode-der #x31
                     (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid '(2 5 4 10)) (pure-tls/acme::encode-der #x1e bmp))))
                    (pure-tls::asn1-node-raw-bytes (third info)) (pure-tls::asn1-node-raw-bytes (fourth info))))))))
      (is (equal "system:masters" (cdr (assoc :organization-name
                  (pure-tls::x509-name-rdns (gr8s.security::parsed-certificate-request-subject (gr8s.security::parse-and-verify-certificate-request rewritten)))))))
      (csr-api-request 403 "/apis/certificates.k8s.io/v1/certificatesigningrequests" :method :post
        :object (csr-fixture rewritten :signer "kubernetes.io/kube-apiserver-client" :usages #("client auth"))))))

;;; PodCertificateRequest over HTTP, at v1 and v1beta1 (KEP-4317, GA in 1.37)

(defun pcr-http-object (name stub)
  (gr8s.resources::core-object
   "apiVersion" "certificates.k8s.io/v1" "kind" "PodCertificateRequest"
   "metadata" (gr8s.resources::core-object "name" name "labels" (gr8s.resources::core-object "e2e" "pcr"))
   "spec" (gr8s.resources::core-object "signerName" "example.com/e2e" "podName" "test-pod"
                             "podUID" "12345678-1234-1234-1234-123456789012"
                             "serviceAccountName" "default" "serviceAccountUID" "12345678-1234-1234-1234-123456789013"
                             "nodeName" "test-node" "nodeUID" "12345678-1234-1234-1234-123456789014"
                             "maxExpirationSeconds" 86400 "stubPKCS10Request" stub)))

(test podcertificaterequests-are-served-at-v1-and-v1beta1
  ;; The 1.37 conformance spec "PodCertificateRequest API operations" drives
  ;; certificates.k8s.io/v1 through create, update, status writes, patches, list
  ;; and deletecollection; v1beta1 stays served for older signers.
  (multiple-value-bind (private-key public-key) (ironclad:generate-key-pair :secp256r1)
    (let ((stub (ag-grpc:base64-encode (gr8s.kubelet::pod-certificate-stub-pkcs10-request private-key public-key))))
      (with-core-api (store directory)
        (values store directory)
        (let* ((v1 (check-core-status 200 "/apis/certificates.k8s.io/v1"))
               (names (map 'list (lambda (entry) (gethash "name" entry)) (gethash "resources" v1))))
          (dolist (name '("podcertificaterequests" "podcertificaterequests/status" "clustertrustbundles"
                          "certificatesigningrequests"))
            (is-true (member name names :test #'equal) "v1 lacks ~A" name))
          (is (member "deletecollection"
                      (coerce (gethash "verbs" (discovery-entry v1 "podcertificaterequests")) 'list) :test #'equal)))
        (let* ((collection "/apis/certificates.k8s.io/v1/namespaces/default/podcertificaterequests")
               (item (concatenate 'string collection "/test"))
               (created (check-core-status 201 collection :method :post :object (pcr-http-object "test" stub))))
          (is (equal "certificates.k8s.io/v1" (gethash "apiVersion" created)))
          (is (equal stub (gethash "stubPKCS10Request" (gethash "spec" created))))
          ;; The same object read through v1beta1.
          (is (equal "certificates.k8s.io/v1beta1"
                     (gethash "apiVersion" (check-core-status 200 "/apis/certificates.k8s.io/v1beta1/namespaces/default/podcertificaterequests/test"))))
          ;; The spec is immutable; labels are not.
          (let ((changed (gr8s.resources::copy-core-object created)))
            (setf (gethash "podName" (gethash "spec" changed)) "other")
            (check-core-status 422 item :method :put :object changed))
          (check-core-status 200 item :method :patch :content-type "application/merge-patch+json"
                             :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "labels" (gr8s.resources::core-object "x" "y"))))
          ;; A main-resource write cannot set status; the status subresource can.
          (let ((ignored (check-core-status 200 item :method :patch :content-type "application/merge-patch+json"
                                            :object (gr8s.resources::core-object "status" (gr8s.resources::core-object "certificateChain" "x")))))
            (is (null (gethash "status" ignored))))
          ;; A status write must be a terminal transition, as upstream validates it: here Denied.
          (flet ((denied-p (status)
                   (equal "Denied" (gethash "type" (aref (gethash "conditions" (gethash "status" status)) 0)))))
            (let ((status (check-core-status 200 (concatenate 'string item "/status") :method :patch
                                             :content-type "application/json-patch+json"
                                             :object (vector (gr8s.resources::core-object
                                                              "op" "add" "path" "/status/conditions"
                                                              "value" (vector (gr8s.resources::core-object
                                                                               "type" "Denied" "status" "True" "reason" "Policy"
                                                                               "message" "denied" "lastTransitionTime" "2026-01-01T00:00:00Z")))))))
              (is (equal "certificates.k8s.io/v1" (gethash "apiVersion" status)))
              (is (denied-p status)))
            (let ((status (check-core-status 200 "/apis/certificates.k8s.io/v1beta1/namespaces/default/podcertificaterequests/test/status")))
              (is (equal "certificates.k8s.io/v1beta1" (gethash "apiVersion" status)))
              (is (denied-p status))))
          ;; Signers list and watch their own requests by spec.signerName.
          (is (= 1 (length (gethash "items" (check-core-status 200 "/apis/certificates.k8s.io/v1/podcertificaterequests"
                                                                 :parameters '(("fieldSelector" . "spec.signerName=example.com/e2e")))))))
          (is (= 0 (length (gethash "items" (check-core-status 200 "/apis/certificates.k8s.io/v1/podcertificaterequests"
                                                                 :parameters '(("fieldSelector" . "spec.signerName=example.com/other")))))))
          (check-core-status 200 "/apis/certificates.k8s.io/v1/clustertrustbundles"
                             :parameters '(("fieldSelector" . "spec.signerName=example.com/e2e")))
          (check-core-status 200 collection :method :delete :parameters '(("labelSelector" . "e2e=pcr")))
          (check-core-status 404 item))))))

;; KEP-555: CSR /approval and /status, and a CRD's /status, take server-side apply, owning what
;; they declare under their subresource; other writes record an Update manager.
(test csr-and-crd-status-subresources-take-apply
  (with-csr-api (store directory)
    (let ((item "/apis/certificates.k8s.io/v1/certificatesigningrequests/example-csr"))
      (csr-api-request 201 "/apis/certificates.k8s.io/v1/certificatesigningrequests" :method :post
                       :object (csr-fixture (csr-crypto-fixture directory "ec")))
      (flet ((entry (path manager)
               (find manager (gethash "managedFields" (gethash "metadata" (csr-api-request 200 path)))
                     :test #'equal :key (lambda (entry) (gethash "manager" entry))))
             (apply-to (path text manager)
               (multiple-value-bind (body status)
                   (drakma:http-request (format nil "http://127.0.0.1:~D~A" *csr-api-port* path)
                                        :method :patch :content-type "application/apply-patch+yaml" :content text
                                        :parameters (list (cons "fieldManager" manager)))
                 (is (= 200 status) "~A: ~A" path body)
                 (com.inuoe.jzon:parse body))))
        (let ((approved (apply-to (concatenate 'string item "/approval")
                                  (format nil "apiVersion: certificates.k8s.io/v1~%kind: CertificateSigningRequest~%metadata:~%  name: example-csr~%status:~%  conditions:~%  - type: Approved~%    status: \"True\"~%    reason: ApprovedByPolicy~%")
                                  "approver")))
          (is (equal "Approved" (gethash "type" (aref (gethash "conditions" (gethash "status" approved)) 0)))))
        (let ((approver (entry item "approver")))
          (is (equal "Apply" (and approver (gethash "operation" approver))))
          (is (equal "approval" (and approver (gethash "subresource" approver)))))
        (csr-api-request 200 (concatenate 'string item "/status") :method :patch :content-type "application/merge-patch+json"
                         :object (gr8s.resources::core-object
                                  "status" (gr8s.resources::core-object
                                            "certificate" (ag-grpc:base64-encode (csr-crypto-fixture directory "rsa" :certificate t)))))
        (is (find "Update" (gethash "managedFields" (gethash "metadata" (csr-api-request 200 item)))
                  :test #'equal :key (lambda (entry) (gethash "operation" entry)))
            "a merge-patch to /status records an Update manager")
        ;; A CRD's /status.
        (csr-api-request 201 "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" :method :post :object (crd-fixture))
        (let* ((definition "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.widgets.example.test")
               (status (apply-to (concatenate 'string definition "/status")
                                 (format nil "apiVersion: apiextensions.k8s.io/v1~%kind: CustomResourceDefinition~%metadata:~%  name: widgets.widgets.example.test~%status:~%  conditions:~%  - type: Example~%    status: \"True\"~%    reason: Testing~%    message: applied~%")
                                 "crd-tool")))
          (is (find "Example" (gethash "conditions" (gethash "status" status)) :test #'equal
                    :key (lambda (condition) (gethash "type" condition))))
          (let ((tool (entry definition "crd-tool")))
            (is (equal "Apply" (and tool (gethash "operation" tool))))
            (is (equal "status" (and tool (gethash "subresource" tool))))))))))
