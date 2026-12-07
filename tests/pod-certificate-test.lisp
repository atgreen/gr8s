;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; podCertificate projected volumes (KEP-4317): the node generates a pod's
;;;; keypair locally and reports a signed PKCS#10 stub as a claim; the control
;;;; plane turns the claim into a PodCertificateRequest; a built-in signer issues
;;;; a short-lived SPIFFE leaf from the cluster CA; and the node mounts the
;;;; credential bundle only once the request is signed, gating the pod until then.

(in-package #:gr8s/tests)
(in-suite gr8s)

(defparameter *pod-certificate-volume*
  "[{\"name\":\"svid\",\"projected\":{\"defaultMode\":384,\"sources\":[{\"podCertificate\":{
      \"signerName\":\"podidentity.podcert.ate.dev/identity\",\"keyType\":\"ECDSAP256\",
      \"credentialBundlePath\":\"creds.pem\",\"keyPath\":\"key.pem\",\"certificateChainPath\":\"chain.pem\"}}]}}]")

(defun pod-certificate-source (&rest pairs)
  (apply #'gr8s.resources::core-object pairs))

;;; --- admission ---------------------------------------------------------------

(test pod-certificate-source-admission
  (flet ((validate (part)
           (gr8s.kubelet::validate-projected-source
            (gr8s.resources::core-object "sources" (vector (gr8s.resources::core-object "podCertificate" part))))))
    ;; A well-formed source with a signer, the one supported keyType and a path.
    (finishes (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256"
                                                "credentialBundlePath" "creds.pem")))
    ;; signerName is required.
    (signals gr8s.model::kubernetes-error (validate (pod-certificate-source "keyType" "ECDSAP256" "keyPath" "k")))
    ;; Every keyType upstream allows is accepted; any other is not.
    (dolist (key-type '("RSA3072" "RSA4096" "ECDSAP256" "ECDSAP384" "ECDSAP521" "ED25519"))
      (finishes (validate (pod-certificate-source "signerName" "s" "keyType" key-type "keyPath" "k"))))
    (handler-case (progn (validate (pod-certificate-source "signerName" "s" "keyType" "RSA2048" "keyPath" "k"))
                         (fail "RSA2048 was accepted"))
      (gr8s.model::kubernetes-error (condition)
        (is (search "keyType: Unsupported value: \"RSA2048\": supported values: \"RSA3072\", \"RSA4096\""
                    (princ-to-string condition)))))
    ;; At least one output path is required.
    (signals gr8s.model::kubernetes-error (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256")))
    ;; maxExpirationSeconds is bounded below by one hour.
    (signals gr8s.model::kubernetes-error (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256"
                                                                     "keyPath" "k" "maxExpirationSeconds" 60)))
    ;; Two output paths cannot collide.
    (signals gr8s.model::kubernetes-error (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256"
                                                                     "keyPath" "same" "certificateChainPath" "same")))
    ;; userAnnotations (string map, copied into unverifiedUserAnnotations) and
    ;; user (file-owner UID) are accepted; a non-UID user is refused.
    (finishes (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256" "keyPath" "k"
                                                "userAnnotations" (gr8s.resources::core-object "postgres.podcert.ate.dev/username" "owner")
                                                "user" 65532)))
    (signals gr8s.model::kubernetes-error (validate (pod-certificate-source "signerName" "s" "keyType" "ECDSAP256"
                                                                     "keyPath" "k" "user" -1)))))

(test pod-certificate-private-key-is-pkcs8-not-sec1
  ;; KEP-4317 credential bundles carry the key as PKCS#8 (PEM "PRIVATE KEY").
  ;; SEC1 ("EC PRIVATE KEY") is rejected by strict loaders such as Agent
  ;; Substrate's objectstore-plugin ("unknown PEM block type EC PRIVATE KEY").
  (multiple-value-bind (priv pub) (ironclad:generate-key-pair :secp256r1)
    (declare (ignore pub))
    (let ((pem (gr8s.kubelet::ec-private-key-pkcs8-pem priv)))
      (is (uiop:string-prefix-p "-----BEGIN PRIVATE KEY-----" pem))
      (is (null (search "EC PRIVATE KEY" pem)))
      ;; It parses back as a valid PKCS#8 key.
      (finishes (pure-tls::parse-pkcs8-private-key
                 (pure-tls::pem-decode (trivial-utf-8:string-to-utf-8-bytes pem) "PRIVATE KEY"))))))

;;; Every keyType the node generates gives a stub request that verifies, with the algorithm
;;; Go picks for the key, and a PKCS#8 key that parses back. RSA4096 is left out only to keep
;;; the suite quick; it is RSA3072's code with a larger modulus.
(test pod-certificate-key-types-give-verifiable-requests-and-pkcs8-keys
  (dolist (key-type '("RSA3072" "ECDSAP256" "ECDSAP384" "ECDSAP521" "ED25519"))
    (let* ((key (gr8s.kubelet::generate-pod-certificate-key key-type))
           (pem (gr8s.kubelet::pod-certificate-key-pkcs8-pem key))
           (der (gr8s.kubelet::pod-certificate-stub-pkcs10-request key)))
      (is (uiop:string-prefix-p "-----BEGIN PRIVATE KEY-----" pem) "~A key PEM" key-type)
      (finishes (pure-tls::parse-pkcs8-private-key
                 (pure-tls::pem-decode (trivial-utf-8:string-to-utf-8-bytes pem) "PRIVATE KEY")))
      (is (equalp (gr8s.kubelet::pod-certificate-key-spki key)
                  (gr8s.security::parsed-certificate-request-spki-der
                   (gr8s.security::parse-and-verify-certificate-request
                    (trivial-utf-8:string-to-utf-8-bytes (pure-tls/acme::wrap-pem "CERTIFICATE REQUEST" der)))))
          "~A stub request verifies and carries its key" key-type)
      (when (eq :rsa (getf key :type))
        (is (= 65537 (getf key :e)))
        (is (= 3072 (integer-length (getf key :n))))))))

;;; --- node: claim, gating, projection -----------------------------------------

(defun count-pem-certificates (text)
  (loop with needle = "BEGIN CERTIFICATE" for start = 0 then (+ hit (length needle))
        for hit = (search needle text :start2 start) while hit count hit))

(test pod-certificate-node-gates-then-mounts
  (with-projection (runtime store directory)
    (let* ((pod (create-pod store (projection-pod *pod-certificate-volume*)))
           (volume (aref (gethash "volumes" (gethash "spec" (gr8s.model::pod-to-object pod))) 0)))
      ;; Before any request is signed, the node signals pending, so the volume is
      ;; not materialized and the pod stays Pending.
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::pod-volume-desired-files runtime pod volume))
      ;; Generating the keypair left exactly one claim to report, with the pod's
      ;; identity and the signed PKCS#10 stub -- and no private key or deprecated
      ;; v1beta1 public-key field.
      (let ((claims (gr8s.kubelet::node-pending-pod-certificate-claims store)))
        (is (= 1 (length claims)))
        (let ((claim (first claims)))
          (is (string= "sonobuoy" (getf claim :namespace)))
          (is (string= "podidentity.podcert.ate.dev/identity" (getf claim :signer-name)))
          (is (string= "projected" (getf claim :pod-name)))
          (is (plusp (length (getf claim :stub-pkcs10-request))))
          (is (zerop (length (getf claim :pkix-public-key ""))))
          ;; The claim carries no private key material of any kind.
          (is (null (getf claim :private-key-pem)))
          ;; A source that names no lifetime still gets the kubelet default, so
          ;; signers that dereference maxExpirationSeconds don't see nil.
          (is (eql 86400 (getf claim :max-expiration-seconds))))
        ;; The claim name is stable across retries (same keypair, same request).
        (signals gr8s.runtime::runtime-error (gr8s.kubelet::pod-volume-desired-files runtime pod volume))
        (is (string= (getf (first (gr8s.kubelet::node-pending-pod-certificate-claims store)) :name)
                     (getf (first claims) :name))))
      ;; Simulate the signer having filled the request's status in this node's
      ;; store (what the projection delivers): the node now mounts the bundle.
      (let* ((claim (first (gr8s.kubelet::node-pending-pod-certificate-claims store)))
             (name (getf claim :name)))
        (gr8s.resources::create-core-resource
         store "podcertificaterequests"
         (gr8s.kubelet::build-pod-certificate-request :name name :namespace "sonobuoy"
                                              :signer-name "podidentity.podcert.ate.dev/identity"
                                              :pkix-public-key (getf claim :pkix-public-key)
                                              :pod-name "projected" :pod-uid (gr8s.model::pod-uid pod))
         "sonobuoy")
        (gr8s.resources::update-core-resource store "podcertificaterequests" "sonobuoy" name
          (lambda (current)
            (setf (gethash "status" current)
                  (gr8s.resources::core-object "certificateChain" (format nil "-----BEGIN CERTIFICATE-----~%LEAF~%-----END CERTIFICATE-----~%")))
            current))
        (let ((files (gr8s.kubelet::pod-volume-desired-files runtime pod volume)))
          (is (= 3 (length files)))
          (flet ((file-text (path)
                   (trivial-utf-8:utf-8-bytes-to-string
                    (second (find path files :key #'first :test #'equal)))))
            ;; The credential bundle is the private key PEM then the chain PEM.
            (let ((bundle (file-text "creds.pem")) (key (file-text "key.pem")) (chain (file-text "chain.pem")))
              (is (uiop:string-prefix-p "-----BEGIN PRIVATE KEY-----" key))
              (is (search "BEGIN CERTIFICATE" chain))
              (is (string= bundle (gr8s.kubelet::pod-certificate-credential-bundle key chain))))))))))

(test pod-certificate-rotates-at-begin-refresh-at
  ;; KEP-4317: past beginRefreshAt the kubelet asks for the next certificate under a fresh
  ;; key, keeps serving the current one until it is issued, then switches.
  (with-projection (runtime store directory)
    (let* ((pod (create-pod store (projection-pod *pod-certificate-volume*)))
           (volume (aref (gethash "volumes" (gethash "spec" (gr8s.model::pod-to-object pod))) 0)))
      (flet ((issue (claim leaf begin)
               (let ((name (getf claim :name)))
                 (gr8s.resources::create-core-resource
                  store "podcertificaterequests"
                  (gr8s.kubelet::build-pod-certificate-request :name name :namespace "sonobuoy"
                                                               :signer-name "podidentity.podcert.ate.dev/identity"
                                                               :pkix-public-key (getf claim :pkix-public-key)
                                                               :pod-name "projected" :pod-uid (gr8s.model::pod-uid pod))
                  "sonobuoy")
                 (gr8s.resources::update-core-resource store "podcertificaterequests" "sonobuoy" name
                   (lambda (current)
                     (setf (gethash "status" current)
                           (gr8s.resources::core-object
                            "certificateChain" (format nil "-----BEGIN CERTIFICATE-----~%~A~%-----END CERTIFICATE-----~%" leaf)
                            "beginRefreshAt" begin))
                     current))))
             (chain-text ()
               (trivial-utf-8:utf-8-bytes-to-string
                (second (find "chain.pem" (gr8s.kubelet::pod-volume-desired-files runtime pod volume)
                              :key #'first :test #'equal)))))
        (signals gr8s.runtime::runtime-error (gr8s.kubelet::pod-volume-desired-files runtime pod volume))
        ;; Issued with its refresh time already past.
        (issue (first (gr8s.kubelet::node-pending-pod-certificate-claims store)) "FIRST" "2000-01-01T00:00:00Z")
        (is (search "FIRST" (chain-text)))
        ;; A second claim, for the next certificate, under a new name and key.
        (let ((claims (gr8s.kubelet::node-pending-pod-certificate-claims store)))
          (is (= 2 (length claims)))
          (is (string/= (getf (first claims) :name) (getf (second claims) :name)))
          (is (string/= (getf (first claims) :stub-pkcs10-request) (getf (second claims) :stub-pkcs10-request)))
          ;; Once the next one is issued, the volume carries it.
          ;; The next claim's name is the first's with its generation appended. A random
          ;; name of its own can hold "-1" too, after the Pod's name.
          (issue (find-if (lambda (claim) (uiop:string-suffix-p (getf claim :name) "-1")) claims)
                 "SECOND" "2999-01-01T00:00:00Z")
          (is (search "SECOND" (chain-text)))
          (is (= 1 (length (gr8s.kubelet::node-pending-pod-certificate-claims store)))))))))

;;; --- control plane: claim -> request, built-in signer -----------------------

(defun pod-certificate-pod-on (node)
  "The projected-certificate test Pod, bound to NODE."
  (let ((object (gr8s.model::pod-to-object (projection-pod *pod-certificate-volume*))))
    (setf (gethash "nodeName" (gethash "spec" object)) node)
    (parse-pod object)))

(defun pod-certificate-claim-from (store)
  "Build the node-protocol claim message for the single pending claim in STORE."
  (gr8s.agent::pod-certificate-claim-message (first (gr8s.kubelet::node-pending-pod-certificate-claims store))))

(test pod-certificate-user-annotations-reach-the-request
  (with-projection (runtime store directory)
    (values directory)
    (let* ((object (gr8s.model::pod-to-object (projection-pod *pod-certificate-volume*)))
           (volume (aref (gethash "volumes" (gethash "spec" object)) 0))
           (source (gethash "podCertificate"
                            (aref (gethash "sources" (gethash "projected" volume)) 0))))
      (setf (gethash "userAnnotations" source)
            (gr8s.resources::core-object "postgres.podcert.ate.dev/username" "owner"))
      (setf (gethash "nodeName" (gethash "spec" object)) "n1")
      (let* ((pod (create-pod store (parse-pod object)))
             (stored-volume (aref (gethash "volumes" (gethash "spec" (gr8s.model::pod-to-object pod))) 0)))
        (signals gr8s.runtime::runtime-error
          (gr8s.kubelet::pod-volume-desired-files runtime pod stored-volume))
        (let* ((claim (pod-certificate-claim-from store))
               (name (gr8s.node.v1::name claim)))
          (gr8s.controllers::ensure-pod-certificate-request-from-claim store "n1" claim)
          (let* ((request (gr8s.resources::get-core-resource store "podcertificaterequests" "sonobuoy" name))
                 (annotations (gethash "unverifiedUserAnnotations" (gethash "spec" request))))
            (is (string= "owner"
                         (gethash "postgres.podcert.ate.dev/username" annotations)))))))))

(test pod-certificate-control-plane-creates-and-signs
  ;; Exercise gr8s's optional built-in signer (off by default) by opting this
  ;; signer name in, as a standalone gr8s without Agent Substrate would.
  (let ((gr8s.controllers::*pod-certificate-signers* '("podidentity.podcert.ate.dev/identity")))
   (with-projection (runtime store directory)
    (let* ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory)))
           (pod (create-pod store (pod-certificate-pod-on "n1")))
           (volume (aref (gethash "volumes" (gethash "spec" (gr8s.model::pod-to-object pod))) 0)))
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::pod-volume-desired-files runtime pod volume))
      ;; The control plane turns the node's claim into a PodCertificateRequest,
      ;; attributing the node from the (here simulated) session.
      (let* ((claim (pod-certificate-claim-from store))
             (name (gr8s.node.v1::name claim)))
        (gr8s.controllers::ensure-pod-certificate-request-from-claim store "n1" claim)
        (let ((pcr (gr8s.resources::get-core-resource store "podcertificaterequests" "sonobuoy" name)))
          (is (string= "n1" (gethash "nodeName" (gethash "spec" pcr))))
          (let ((spec (gethash "spec" pcr)))
            (is (string= (gr8s.node.v1::stub-pkcs10-request claim)
                         (gethash "stubPKCS10Request" spec)))
            (multiple-value-bind (value present) (gethash "pkixPublicKey" spec)
              (declare (ignore value))
              (is (null present))))
          (is (zerop (length (gethash "certificateChain" (gethash "status" pcr (gr8s.resources::core-object)) "")))))
        ;; A second claim for the same key is idempotent (no duplicate/replace).
        (gr8s.controllers::ensure-pod-certificate-request-from-claim store "n1" claim)
        (is (= 1 (length (gr8s.resources::list-core-resources store "podcertificaterequests"))))
        ;; The built-in signer issues a two-cert SPIFFE chain from the cluster CA.
        (gr8s.controllers::reconcile-pod-certificate-requests store pki)
        (let* ((pcr (gr8s.resources::get-core-resource store "podcertificaterequests" "sonobuoy" name))
               (status (gethash "status" pcr))
               (chain (gethash "certificateChain" status)))
          (is (= 2 (count-pem-certificates chain)))
          (is (plusp (length (gethash "notAfter" status))))
          (is (plusp (length (gethash "notBefore" status)))))
        ;; With the signed request in its store, the node now mounts the bundle.
        (let ((files (gr8s.kubelet::pod-volume-desired-files runtime pod volume)))
          (is (= 3 (length files)))))))))

(test pod-certificate-signer-leaves-foreign-signers-pending
  ;; The built-in signer owns one name here; a request for any other signer is
  ;; left Pending for whatever controller owns it (e.g. Agent Substrate's).
  (let ((gr8s.controllers::*pod-certificate-signers* '("podidentity.podcert.ate.dev/identity")))
   (with-temporary-store (store directory)
    (let ((pki (gr8s.security::ensure-cluster-pki (merge-pathnames "pki/" directory))))
      (gr8s.resources::create-core-resource
       store "podcertificaterequests"
       (gr8s.kubelet::build-pod-certificate-request :name "foreign" :namespace "default"
                                            :signer-name "example.com/other"
                                            :pkix-public-key "QUJD" :pod-name "p" :pod-uid "u")
       "default")
      (gr8s.controllers::reconcile-pod-certificate-requests store pki)
      (let ((pcr (gr8s.resources::get-core-resource store "podcertificaterequests" "default" "foreign")))
        (is (zerop (length (gethash "certificateChain" (gethash "status" pcr (gr8s.resources::core-object)) "")))))))))

;;; --- projection back to the node --------------------------------------------

(test pod-certificate-request-projects-spec-and-status-to-node
  (with-temporary-store (store directory)
    (gr8s.resources::create-core-resource
     store "podcertificaterequests"
     (gr8s.kubelet::build-pod-certificate-request :name "req" :namespace "ate-system"
                                          :signer-name "podidentity.podcert.ate.dev/identity"
                                          :pkix-public-key "QUJD" :pod-name "demo" :pod-uid "uid-1")
     "ate-system")
    (gr8s.resources::update-core-resource store "podcertificaterequests" "ate-system" "req"
      (lambda (current)
        (setf (gethash "status" current) (gr8s.resources::core-object "certificateChain" "PEM"))
        current))
    (let ((resources (make-hash-table :test #'equal)))
      (gr8s.kubelet::install-service-discovery-projection
       resources (slot-value (gr8s.controllers::node-desired-state-snapshot store "n1")
                             'gr8s.node.v1::service-discovery-objects-json))
      (let ((projected (gethash (gr8s.resources::core-resource-key "podcertificaterequests" "ate-system" "req") resources)))
        (is (not (null projected)))
        (is (string= "podidentity.podcert.ate.dev/identity" (gethash "signerName" (gethash "spec" projected))))
        (is (string= "PEM" (gethash "certificateChain" (gethash "status" projected))))))))

(test pod-certificate-claims-only-for-a-pod-the-node-runs
  "podster-gcb6: a node's claim was taken at its word, so a compromised node could have
a request made, and signed, for any namespace and service account, and could delete
another's request. A claim stands only for a Pod bound to that node, of that UID and
service account, with a podCertificate source of that name and signer."
  (with-projection (runtime store directory)
    (values directory)
    (let* ((pod (create-pod store (pod-certificate-pod-on "n1")))
           (volume (aref (gethash "volumes" (gethash "spec" (gr8s.model::pod-to-object pod))) 0)))
      (signals gr8s.runtime::runtime-error (gr8s.kubelet::pod-volume-desired-files runtime pod volume))
      (let* ((claim (pod-certificate-claim-from store))
             (name (gr8s.node.v1::name claim)))
        (flet ((refused (node &rest changes)
                 (let ((forged (pod-certificate-claim-from store)))
                   (loop for (slot value) on changes by #'cddr
                         do (setf (slot-value forged (find-symbol (symbol-name slot) :gr8s.node.v1)) value))
                   (gr8s.controllers::ensure-pod-certificate-request-from-claim store node forged)
                   (null (ignore-errors (gr8s.resources::get-core-resource
                                         store "podcertificaterequests" "sonobuoy" (gr8s.node.v1::name forged)))))))
          (is (refused "n2") "a node the Pod isn't bound to")
          (is (refused "n1" :pod-uid "not-the-pod") "another incarnation")
          (is (refused "n1" :service-account-name "admin") "another service account")
          (is (refused "n1" :signer-name "example.com/other") "another signer")
          (is (refused "n1" :name "made-up") "a request the Pod has no source for"))
        ;; The real claim is made; a forged one doesn't replace or delete it.
        (gr8s.controllers::ensure-pod-certificate-request-from-claim store "n1" claim)
        (let ((made (gr8s.resources::get-core-resource store "podcertificaterequests" "sonobuoy" name))
              (forged (pod-certificate-claim-from store)))
          (setf (slot-value forged 'gr8s.node.v1::stub-pkcs10-request) "AAAA")
          (gr8s.controllers::ensure-pod-certificate-request-from-claim store "n2" forged)
          (is (equal (gethash "uid" (gethash "metadata" made))
                     (gethash "uid" (gethash "metadata" (gr8s.resources::get-core-resource
                                                         store "podcertificaterequests" "sonobuoy" name))))))))))
