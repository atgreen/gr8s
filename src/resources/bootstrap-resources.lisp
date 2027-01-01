;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Validate durable Namespace, ServiceAccount and RBAC API objects used to
;;;; bootstrap in-cluster clients. Storage transactions, optimistic revisions
;;;; and HTTP patch semantics are shared with the core resource implementation.

(in-package #:gr8s.resources)

;; Special before their first use here, which is compiled before their definitions: a
;; LET of one would otherwise bind it lexically, and a read warns (podster-8o0k).
(defvar *authenticated-api-identity*) ; defined in api-identity.lisp

(defun bootstrap-string-array (value context &key nonempty)
  "Validate a JSON array of strings and optionally require at least one item."
  (unless (and (vectorp value) (not (stringp value))
               (or (not nonempty) (plusp (length value)))
               (every (lambda (item) (and (stringp item) (plusp (length item)))) value))
    (core-resource-error 422 "Invalid" "~A must be an array of nonempty strings" context))
  value)

(defun ipv4-literal-octets (string)
  "The four octets of dotted-quad STRING, or NIL. Strict like Go's net.ParseIP:
   no leading zeros, no fewer or more than four parts."
  (let ((parts (uiop:split-string string :separator ".")))
    (when (and (= 4 (length parts))
               (every (lambda (part)
                        (and (<= 1 (length part) 3) (every #'digit-char-p part)
                             (or (= 1 (length part)) (char/= #\0 (char part 0)))
                             (<= (parse-integer part) 255)))
                      parts))
      (coerce (mapcar #'parse-integer parts) '(simple-array (unsigned-byte 8) (4))))))

(defun ipv6-literal-octets (string)
  "The sixteen octets of IPv6 literal STRING, or NIL. Accepts one \"::\" and a
   trailing embedded dotted quad; rejects zones and groups over four hex digits."
  (labels ((groups (text allow-ipv4)
             ;; TEXT's 16-bit groups as a list, or :invalid.
             (if (zerop (length text))
                 '()
                 (loop with parts = (uiop:split-string text :separator ":")
                       for (part . more) on parts
                       for ipv4 = (and allow-ipv4 (null more) (find #\. part)
                                       (ipv4-literal-octets part))
                       if ipv4
                         append (list (logior (ash (aref ipv4 0) 8) (aref ipv4 1))
                                      (logior (ash (aref ipv4 2) 8) (aref ipv4 3)))
                       else if (and (<= 1 (length part) 4)
                                    (every (lambda (c) (digit-char-p c 16)) part))
                              collect (parse-integer part :radix 16)
                       else do (return :invalid)))))
    (let* ((double (search "::" string))
           (head (groups (if double (subseq string 0 double) string) (not double)))
           (tail (and double (groups (subseq string (+ double 2)) t))))
      (when (and (listp head) (listp tail)
                 (not (and double (search "::" string :start2 (1+ double))))
                 (if double
                     (<= (+ (length head) (length tail)) 7)
                     (= 8 (length head))))
        (let ((all (append head (make-list (- 8 (length head) (length tail)) :initial-element 0) tail))
              (octets (make-array 16 :element-type '(unsigned-byte 8))))
          (loop for group in all
                for index from 0 by 2
                do (setf (aref octets index) (ldb (byte 8 8) group)
                         (aref octets (1+ index)) (ldb (byte 8 0) group)))
          octets)))))

(defun certificate-ip-address-octets (address)
  "The octets a certificate's iPAddress SAN carries for ADDRESS (4 for IPv4, 16
   for IPv6), or NIL when ADDRESS is not an IP literal."
  (and (stringp address)
       (if (find #\: address)
           (ipv6-literal-octets address)
           (ipv4-literal-octets address))))

(defun validate-rbac-rules (rules cluster-p)
  "Validate resource and nonresource RBAC policy rule shapes."
  (unless (and (vectorp rules) (not (stringp rules)))
    (core-resource-error 422 "Invalid" "rules must be an array"))
  (loop for rule across rules
        do (require-object rule "rule")
           (reject-unsupported-fields rule '("verbs" "apiGroups" "resources" "resourceNames" "nonResourceURLs") "rule")
           (bootstrap-string-array (gethash "verbs" rule) "rule.verbs" :nonempty t)
           (if (gethash "nonResourceURLs" rule)
               (progn
                 (unless cluster-p (core-resource-error 422 "Invalid" "Roles cannot grant nonResourceURLs"))
                 (when (or (gethash "resources" rule) (gethash "apiGroups" rule) (gethash "resourceNames" rule))
                   (core-resource-error 422 "Invalid" "Nonresource rules cannot contain resource fields"))
                 (bootstrap-string-array (gethash "nonResourceURLs" rule) "rule.nonResourceURLs" :nonempty t)
                 (loop for url across (gethash "nonResourceURLs" rule)
                       ;; A lone * is how upstream's cluster-admin grants every URL.
                       unless (or (equal url "*") (and (plusp (length url)) (char= #\/ (char url 0))))
                         do (core-resource-error 422 "Invalid" "nonResourceURLs must begin with /")))
               (progn
                 (bootstrap-string-array (gethash "resources" rule) "rule.resources" :nonempty t)
                 (let ((groups (gethash "apiGroups" rule)))
                   (unless (and (vectorp groups) (not (stringp groups)) (plusp (length groups))
                                (every #'stringp groups))
                     (core-resource-error 422 "Invalid" "rule.apiGroups must be a nonempty string array")))
                 (when (gethash "resourceNames" rule)
                   (bootstrap-string-array (gethash "resourceNames" rule) "rule.resourceNames"))))))

(defun default-rbac-api-group (object group)
  "Apply Kubernetes string defaulting without treating a supplied nonstring as empty."
  (multiple-value-bind (value present) (gethash "apiGroup" object)
    (when (or (not present) (eq value 'null) (equal value ""))
      (setf (gethash "apiGroup" object) group))))

(defun validate-rbac-binding (object cluster-p)
  "Validate binding role references and subject identities."
  (let* ((ref (require-object (gethash "roleRef" object) "roleRef"))
         (subjects (gethash "subjects" object #())))
    (default-rbac-api-group ref "rbac.authorization.k8s.io")
    (unless (and (equal "rbac.authorization.k8s.io" (gethash "apiGroup" ref))
                 (member (gethash "kind" ref) (if cluster-p '("ClusterRole") '("Role" "ClusterRole")) :test #'equal)
                 (path-segment-name-p (gethash "name" ref)))
      (core-resource-error 422 "Invalid" "Invalid roleRef"))
    (unless (and (vectorp subjects) (not (stringp subjects)))
      (core-resource-error 422 "Invalid" "subjects must be an array"))
    (loop for subject across subjects
          for kind = (gethash "kind" (require-object subject "subject"))
          do (unless (member kind '("User" "Group" "ServiceAccount") :test #'equal)
               (core-resource-error 422 "Invalid" "Invalid subject kind"))
             (require-nonempty-string (gethash "name" subject) "subject.name")
             (default-rbac-api-group subject (if (equal kind "ServiceAccount") "" "rbac.authorization.k8s.io"))
             (if (equal kind "ServiceAccount")
                 (unless (and (dns-subdomain-p (gethash "name" subject))
                              (or (not cluster-p) (dns-label-p (gethash "namespace" subject)))
                              (equal "" (gethash "apiGroup" subject "")))
                   (core-resource-error 422 "Invalid" "Invalid ServiceAccount subject"))
                 (unless (equal "rbac.authorization.k8s.io" (gethash "apiGroup" subject))
                   (core-resource-error 422 "Invalid" "User and Group subjects require the RBAC apiGroup"))))))

(defun validate-gateway-port (value context)
  "Validate a Gateway listener/port number is an integer in 1..65535."
  (unless (and (integerp value) (<= 1 value 65535))
    (core-resource-error 422 "Invalid" "~A must be a port number in 1..65535" context)))

(defun gateway-status-resource-p (resource)
  "True for Gateway API collections with controller-owned status."
  (member resource '("gateways" "gatewayclasses") :test #'equal))

(defun normalize-gateway-status (resource object name namespace store)
  "Keep status writes separate from desired state and stamp spec generations."
  (let* ((metadata (gethash "metadata" object))
         (old (and name store
                   (gethash (core-resource-key resource namespace name) (pod-store-resources store))))
         (generation (if old (gethash "generation" (gethash "metadata" old) 1) 1)))
    (unless *typed-api-status-write*
      (if (and old (gethash "status" old))
          (setf (gethash "status" object) (copy-core-object (gethash "status" old)))
          (remhash "status" object)))
    (setf (gethash "generation" metadata)
          (if (and old (not (core-json-equal-p (gethash "spec" old) (gethash "spec" object))))
              (1+ generation) generation)))
  object)

(defun validate-gateway-resource (resource object)
  "Validate a gateway.networking.k8s.io/v1 object's spec against the subset of
   the Gateway API gr8s implements. Fails closed (422) on missing required
   fields or malformed shapes; the spec is otherwise stored as supplied."
  (let ((spec (gethash "spec" object)))
    (unless (hash-table-p spec)
      (core-resource-error 422 "Invalid" "~A spec must be an object"
                           (core-resource-kind resource)))
    (cond
      ((equal resource "gatewayclasses")
       (require-nonempty-string (gethash "controllerName" spec) "spec.controllerName"))
      ((equal resource "gateways")
       (require-nonempty-string (gethash "gatewayClassName" spec) "spec.gatewayClassName")
       (let ((listeners (gethash "listeners" spec)))
         (unless (and (vectorp listeners) (not (stringp listeners)) (plusp (length listeners)))
           (core-resource-error 422 "Invalid" "spec.listeners must be a nonempty array"))
         (loop for listener across listeners
               do (require-object listener "listener")
                  (require-nonempty-string (gethash "name" listener) "listener.name")
                  (require-nonempty-string (gethash "protocol" listener) "listener.protocol")
                  (validate-gateway-port (gethash "port" listener) "listener.port"))))
      ((member resource '("httproutes" "tcproutes" "tlsroutes" "grpcroutes") :test #'equal)
       (let ((rules (gethash "rules" spec)))
         (when rules
           (unless (and (vectorp rules) (not (stringp rules)))
             (core-resource-error 422 "Invalid" "spec.rules must be an array"))
           (loop for rule across rules do (require-object rule "rule"))))
       (let ((hostnames (gethash "hostnames" spec)))
         (when hostnames
           (bootstrap-string-array hostnames "spec.hostnames")))))))

(defparameter +certificate-duration-units+
  `(("ns" . 1/1000000000) ("us" . 1/1000000) (,(format nil "~Cs" (code-char #xB5)) . 1/1000000)
    (,(format nil "~Cs" (code-char #x3BC)) . 1/1000000) ("ms" . 1/1000)
    ("s" . 1) ("m" . 60) ("h" . 3600) ("d" . 86400))
  "Go time.ParseDuration's units, in seconds, plus the d that gr8s has accepted.")

(defun certificate-duration-seconds (value)
  "Parse a Go duration as cert-manager writes them (\"2160h0m0s\", \"1h30m\",
   \"1.5h\", \"500ms\"; also \"90d\") or a plain integer number of seconds.
   Returns whole seconds when positive, or NIL for anything else."
  (let ((seconds
          (cond ((integerp value) value)
                ((and (stringp value) (plusp (length value)))
                 (if (every #'digit-char-p value)
                     (parse-integer value)
                     (let ((position 0) (total 0) (length (length value)))
                       (loop while (< position length)
                             do (let* ((start position)
                                       (digits-end (or (position-if-not (lambda (c) (or (digit-char-p c) (char= c #\.)))
                                                                        value :start start)
                                                       length))
                                       (number-text (subseq value start digits-end))
                                       (unit-end (or (position-if (lambda (c) (or (digit-char-p c) (char= c #\.)))
                                                                  value :start digits-end)
                                                     length))
                                       (unit (cdr (assoc (subseq value digits-end unit-end)
                                                         +certificate-duration-units+ :test #'string=)))
                                       (dot (position #\. number-text)))
                                  (when (or (null unit) (zerop (length number-text))
                                            (and dot (or (find #\. number-text :start (1+ dot))
                                                         (= (length number-text) 1))))
                                    (return-from certificate-duration-seconds nil))
                                  (incf total (* unit (if dot
                                                          (+ (if (plusp dot) (parse-integer number-text :end dot) 0)
                                                             (if (< (1+ dot) (length number-text))
                                                                 (/ (parse-integer number-text :start (1+ dot))
                                                                    (expt 10 (- (length number-text) dot 1)))
                                                                 0))
                                                          (parse-integer number-text))))
                                  (setf position unit-end)))
                       (floor total)))))))
    (and (integerp seconds) (plusp seconds) seconds)))

(defun validate-acme-issuer-spec (acme &key (require-parent-refs t))
  "The ACME issuer gr8s implements: an https directory, an account key Secret and
   HTTP-01 solvers answered by the Gateway. DNS-01, Ingress solvers and external
   account binding fail closed rather than being silently ignored."
  (let ((server (require-nonempty-string (gethash "server" acme) "spec.acme.server")))
    (unless (uiop:string-prefix-p "https://" server)
      (core-resource-error 422 "Invalid" "spec.acme.server must be an https:// URL")))
  ;; Optional upstream; the pure-tls client always registers a contact address.
  (require-nonempty-string (gethash "email" acme) "spec.acme.email")
  (let ((profile (gethash "profile" acme)))
    (when profile (require-nonempty-string profile "spec.acme.profile")))
  (let ((skip (gethash "skipTLSVerify" acme)))
    (unless (member skip '(nil t))
      (core-resource-error 422 "Invalid" "spec.acme.skipTLSVerify must be a boolean")))
  (when (gethash "externalAccountBinding" acme)
    (core-resource-error 422 "Invalid" "spec.acme.externalAccountBinding is not implemented"))
  (require-nonempty-string (gethash "name" (require-object (gethash "privateKeySecretRef" acme)
                                                           "spec.acme.privateKeySecretRef"))
                           "spec.acme.privateKeySecretRef.name")
  (let ((solvers (gethash "solvers" acme)))
    (unless (and (vectorp solvers) (not (stringp solvers)) (plusp (length solvers)))
      (core-resource-error 422 "Invalid" "spec.acme.solvers must be a nonempty array"))
    (loop for solver across solvers
          for http01 = (gethash "http01" (require-object solver "spec.acme.solvers[]"))
          for dns01 = (gethash "dns01" solver)
          do (when (and http01 dns01)
               (core-resource-error 422 "Invalid" "spec.acme.solvers[] must configure http01 or dns01, not both"))
             (when dns01
               (validate-acme-dns01-solver dns01))
             (unless (or dns01 (and (hash-table-p http01) (hash-table-p (gethash "gatewayHTTPRoute" http01))))
               (core-resource-error 422 "Invalid"
                                    "spec.acme.solvers[] must configure http01.gatewayHTTPRoute or dns01.route53; other solvers are not implemented"))
             ;; A solver route with no parents attaches to no listener, so nothing would answer.
             (let ((refs (and (not dns01) (gethash "parentRefs" (gethash "gatewayHTTPRoute" http01)))))
               (unless (or dns01 (not require-parent-refs)
                           (and (vectorp refs) (not (stringp refs)) (plusp (length refs))
                                (every (lambda (ref) (and (hash-table-p ref) (stringp (gethash "name" ref)))) refs)))
                 (core-resource-error 422 "Invalid"
                                      "spec.acme.solvers[].http01.gatewayHTTPRoute.parentRefs must name at least one Gateway"))))))

(defun validate-acme-dns01-solver (dns01)
  "A dns01 solver must be the Route 53 one, with a hosted zone and credentials
   that come from a Secret: the secret access key is never written in a spec."
  (let ((route53 (and (hash-table-p dns01) (gethash "route53" dns01))))
    (unless (and (hash-table-p route53) (= 1 (hash-table-count dns01)))
      (core-resource-error 422 "Invalid" "spec.acme.solvers[].dns01: only route53 is implemented"))
    (let ((zone (gethash "hostedZoneID" route53)))
      (unless (and (stringp zone) (plusp (length zone)) (every #'alphanumericp zone))
        (core-resource-error 422 "Invalid" "spec.acme.solvers[].dns01.route53.hostedZoneID must name the hosted zone")))
    (when (gethash "role" route53)
      (core-resource-error 422 "Invalid" "spec.acme.solvers[].dns01.route53.role is not implemented"))
    (flet ((require-secret-reference (field)
             (let ((reference (require-object (gethash field route53)
                                              (format nil "spec.acme.solvers[].dns01.route53.~A" field))))
               (dolist (part '("name" "key"))
                 (require-nonempty-string (gethash part reference)
                                          (format nil "spec.acme.solvers[].dns01.route53.~A.~A" field part))))))
      (require-secret-reference "secretAccessKeySecretRef")
      (if (gethash "accessKeyIDSecretRef" route53)
          (require-secret-reference "accessKeyIDSecretRef")
          (require-nonempty-string (gethash "accessKeyID" route53)
                                   "spec.acme.solvers[].dns01.route53.accessKeyID")))))

(defun validate-cert-manager-resource (resource object &optional old-spec)
  "Validate a cert-manager.io/v1 object against the subset gr8s implements. Fails
   closed (422) on unsupported issuer types or missing required fields. OLD-SPEC
   is the stored spec on update: rules added since an object was admitted apply
   only when its spec changes, so status writes to it still land."
  (let ((spec (gethash "spec" object)))
    (unless (hash-table-p spec)
      (core-resource-error 422 "Invalid" "~A spec must be an object"
                           (core-resource-kind resource)))
    (cond
      ((member resource '("issuers" "clusterissuers") :test #'equal)
       (let ((configured (loop for key in '("selfSigned" "ca" "acme" "vault" "venafi")
                               when (nth-value 1 (gethash key spec)) collect key)))
         (unless (= 1 (length configured))
           (core-resource-error 422 "Invalid" "Issuer spec must configure exactly one issuer type"))
         (let ((type (first configured)))
           (cond
             ((equal type "selfSigned")
              (require-object (gethash "selfSigned" spec) "spec.selfSigned"))
             ((equal type "ca")
              (let ((ca (require-object (gethash "ca" spec) "spec.ca")))
                (require-nonempty-string (gethash "secretName" ca) "spec.ca.secretName")))
             ((equal type "acme")
              ;; Like renewBefore, a rule newer than some stored issuers: their
              ;; status writes land, and the controller reports them unusable.
              (validate-acme-issuer-spec (require-object (gethash "acme" spec) "spec.acme")
                                         :require-parent-refs
                                         (not (and old-spec (core-json-equal-p old-spec spec)))))
             (t (core-resource-error 422 "Invalid" "Issuer type ~A is not implemented" type))))))
      ((equal resource "challenges")
       (dolist (field '("url" "authorizationURL" "dnsName" "type" "token" "key"))
         (require-nonempty-string (gethash field spec) (format nil "spec.~A" field)))
       (unless (member (gethash "type" spec) '("HTTP-01" "DNS-01") :test #'equal)
         (core-resource-error 422 "Invalid" "spec.type: only HTTP-01 and DNS-01 challenges are implemented")))
      ((equal resource "certificates")
       (require-nonempty-string (gethash "secretName" spec) "spec.secretName")
       (let ((ref (require-object (gethash "issuerRef" spec) "spec.issuerRef")))
         (require-nonempty-string (gethash "name" ref) "spec.issuerRef.name"))
       (let ((common-name (gethash "commonName" spec))
             (alt-names 0))
         (dolist (field '("dnsNames" "ipAddresses" "uris" "emailAddresses"))
           (let ((names (gethash field spec)))
             (when names
               (bootstrap-string-array names (format nil "spec.~A" field))
               (incf alt-names (length names)))))
         (loop for address across (or (gethash "ipAddresses" spec) #())
               unless (certificate-ip-address-octets address)
                 do (core-resource-error 422 "Invalid"
                                         "spec.ipAddresses: ~S is not a valid IP address" address))
         ;; cert-manager's rule; the 90d default duration applies when it is absent.
         (let ((duration (or (certificate-duration-seconds (gethash "duration" spec)) (* 90 24 60 60)))
               (renew-before (certificate-duration-seconds (gethash "renewBefore" spec))))
           (when (and renew-before (>= renew-before duration)
                      (not (and old-spec (core-json-equal-p old-spec spec))))
             (core-resource-error 422 "Invalid" "spec.renewBefore must be shorter than spec.duration")))
         (unless (or (plusp alt-names)
                     (and (stringp common-name) (plusp (length common-name))))
           (core-resource-error 422 "Invalid"
                                "Certificate requires spec.commonName or one of spec.dnsNames, spec.ipAddresses, spec.uris or spec.emailAddresses"))))
      ((equal resource "certificaterequests")
       (let ((ref (require-object (gethash "issuerRef" spec) "spec.issuerRef")))
         (require-nonempty-string (gethash "name" ref) "spec.issuerRef.name"))))))

;;; ClusterTrustBundle validation, as pkg/apis/certificates/validation does it at v1.37.

(defconstant +cluster-trust-bundle-max-size+ (* 1024 1024)
  "certificates.MaxTrustBundleSize: the largest spec.trustBundle accepted.")

(defun cluster-trust-bundle-invalid (control &rest arguments)
  "Reject a ClusterTrustBundle with upstream's wording."
  (core-resource-error 422 "Invalid" "ClusterTrustBundle ~?" control arguments))

(defun validate-cluster-trust-bundle-name (name signer)
  "ValidateClusterTrustBundleName: a signer-linked bundle is named <signerName with
   / as :>:<DNS subdomain>; any other has no colon and is a DNS subdomain."
  (if (zerop (length signer))
      (progn
        (when (find #\: name)
          (cluster-trust-bundle-invalid "metadata.name: Invalid value: ~S: ClusterTrustBundle without signer name must not have \":\" in its name" name))
        (unless (dns-subdomain-p name)
          (cluster-trust-bundle-invalid "metadata.name: Invalid value: ~S: must be a DNS subdomain" name)))
      (let ((prefix (concatenate 'string (substitute #\: #\/ signer) ":")))
        (unless (uiop:string-prefix-p prefix name)
          (cluster-trust-bundle-invalid "metadata.name: Invalid value: ~S: ClusterTrustBundle for signerName ~A must be named with prefix ~A"
                                        name signer prefix))
        (unless (dns-subdomain-p (subseq name (length prefix)))
          (cluster-trust-bundle-invalid "metadata.name: Invalid value: ~S: the part after ~A must be a DNS subdomain" name prefix)))))

(defun validate-cluster-trust-bundle-anchors (bundle)
  "validateTrustBundle: only header-free CERTIFICATE blocks that parse as X.509 CA
   certificates, at least one of them and none twice."
  (unless (stringp bundle)
    (cluster-trust-bundle-invalid "spec.trustBundle: Required value"))
  (when (> (length (trivial-utf-8:string-to-utf-8-bytes bundle)) +cluster-trust-bundle-max-size+)
    (cluster-trust-bundle-invalid "spec.trustBundle: Too long: may not be more than ~D bytes" +cluster-trust-bundle-max-size+))
  (let ((blocks (handler-case (csr-pem-blocks (trivial-utf-8:string-to-utf-8-bytes bundle))
                  (kubernetes-error (condition)
                    (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": ~A"
                                                  (kubernetes-error-message condition)))))
        (seen nil))
    (loop for (label . der) in blocks for index from 0
          do (unless (equal label "CERTIFICATE")
               (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": entry ~D has bad block type: ~A" index label))
             (let ((certificate (handler-case (if (der-well-formed-p der)
                                                  (pure-tls::parse-certificate der)
                                                  (error "Malformed DER"))
                                  (error () (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": entry ~D does not parse as X.509" index)))))
               (unless (pure-tls::certificate-is-ca-p certificate)
                 (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": entry ~D does not have the CA bit set" index)))
             (when (member der seen :test #'equalp)
               (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": duplicate trust anchor (entry ~D)" index))
             (push der seen))
    (unless seen
      (cluster-trust-bundle-invalid "spec.trustBundle: Invalid value: \"<value omitted>\": at least one trust anchor must be provided"))))

(defun confirm-cluster-trust-bundle-attest (store object existing)
  "Refuse a signer-linked bundle unless the caller may attest for its signer, as upstream's
ClusterTrustBundleAttest admission does: 'attest' on signers/<signerName> or <domain>/*.
Internal writes (no identity) pass, and so does an update that changes neither signer nor
bundle. Without it anyone who may write bundles could publish trust anchors for any signer."
  (let* ((identity *authenticated-api-identity*)
         (spec (or (gethash "spec" object) (core-object)))
         (signer (gethash "signerName" spec))
         (old-spec (and existing (gethash "spec" existing))))
    (when (and store identity (stringp signer) (plusp (length signer))
               (not (and old-spec (equal signer (gethash "signerName" old-spec))
                         (equal (gethash "trustBundle" spec) (gethash "trustBundle" old-spec)))))
      (let ((domain (subseq signer 0 (or (position #\/ signer) (length signer)))))
        (unless (or (service-account-authorized-p store identity "attest" "certificates.k8s.io" "signers" signer nil nil)
                    (service-account-authorized-p store identity "attest" "certificates.k8s.io" "signers"
                                                  (concatenate 'string domain "/*") nil nil))
          (core-resource-error 403 "Forbidden" "user not permitted to attest for signerName ~S" signer))))))

(defun validate-cluster-trust-bundle (object existing)
  "ValidateClusterTrustBundle and, for an update, ValidateClusterTrustBundleUpdate:
   the name matches the signer, the signer is well formed and immutable, and the
   bundle holds only CA certificates (reparsed only when an update changes it)."
  (let* ((spec (or (gethash "spec" object) (core-object)))
         (signer (let ((value (gethash "signerName" spec))) (if (stringp value) value "")))
         (old-spec (and existing (gethash "spec" existing (core-object)))))
    (let ((name (gethash "name" (gethash "metadata" object))))
      ;; A generated name is checked once it exists.
      (when (and (stringp name) (plusp (length name)))
        (validate-cluster-trust-bundle-name name signer)))
    (when (plusp (length signer))
      (handler-case (validate-csr-signer-name signer)
        (kubernetes-error ()
          (cluster-trust-bundle-invalid "spec.signerName: Invalid value: ~S: must be a fully qualified domain and path of the form 'example.com/signer-name'" signer))))
    (when old-spec
      (unless (equal signer (let ((value (gethash "signerName" old-spec))) (if (stringp value) value "")))
        (cluster-trust-bundle-invalid "spec.signerName: Invalid value: ~S: field is immutable" signer)))
    (unless (and old-spec (equal (gethash "trustBundle" spec) (gethash "trustBundle" old-spec)))
      (validate-cluster-trust-bundle-anchors (gethash "trustBundle" spec)))
    (let ((registries (gethash gr8s.image-distribution::+registry-trust-annotation+
                               (gethash "annotations" (gethash "metadata" object) (core-object)))))
      (when registries
        (handler-case (if (stringp registries)
                          (gr8s.image-distribution::registry-trust-annotation-hosts registries)
                          (error "must be a string"))
          (error (condition)
            (cluster-trust-bundle-invalid "metadata.annotations[~A]: Invalid value: ~S: ~A"
                                          gr8s.image-distribution::+registry-trust-annotation+
                                          registries condition)))))))

(defun normalize-bootstrap-resource (resource input namespace name &optional store)
  "Copy, validate and default an implemented bootstrap API object."
  (when (workload-resource-p resource)
    (return-from normalize-bootstrap-resource (normalize-workload-resource resource input namespace name)))
  (when (equal resource "controllerrevisions")
    (return-from normalize-bootstrap-resource (normalize-controller-revision input namespace name)))
  (when (equal resource "events")
    (return-from normalize-bootstrap-resource (normalize-event-resource input namespace name)))
  (when (equal resource "services")
    (return-from normalize-bootstrap-resource (normalize-service-resource input namespace name store)))
  (when (equal resource "podtemplates")
    (return-from normalize-bootstrap-resource (normalize-podtemplate input namespace name)))
  (when (equal resource "podcertificaterequests")
    (return-from normalize-bootstrap-resource (normalize-pod-certificate-request input namespace name store)))
  (let* ((object (copy-core-object (require-object input "resource")))
         (kind (core-resource-kind resource))
         (version (core-resource-api-version resource))
         (metadata (require-object (gethash "metadata" object) "metadata"))
         (fields (cond ((equal resource "namespaces") '("spec" "status"))
                       ((equal resource "serviceaccounts") '("secrets" "imagePullSecrets" "automountServiceAccountToken"))
                       ((equal resource "roles") '("rules"))
                       ((equal resource "clusterroles") '("rules" "aggregationRule"))
                       ((equal resource "networkpolicies") '("spec"))
                       ((member resource '("clusternetworkpolicies" "securityprofiles") :test #'equal)
                        '("spec" "status"))
                       ((equal resource "sandboxprofiles") '("spec"))
                       ;; Status is gr8s's: what it built from the run's policy.
                       ((equal resource "gr8runs") '("spec" "status"))
                       ((equal resource "gatewayclasses") '("spec" "status"))
                       ((member resource '("gateways" "httproutes"
                                           "tcproutes" "tlsroutes" "grpcroutes") :test #'equal)
                        '("spec" "status"))
                       ((member resource '("issuers" "clusterissuers"
                                           "certificates" "certificaterequests" "challenges") :test #'equal)
                        '("spec" "status"))
                       ;; ClusterTrustBundle carries only a spec (signerName +
                       ;; trustBundle PEM); it has no status subresource.
                       ((equal resource "clustertrustbundles") '("spec"))
                       ;; PodCertificateRequest: spec from the node, status
                       ;; (certificateChain + conditions) from the signer.
                       ((equal resource "podcertificaterequests") '("spec" "status"))
                       (t '("roleRef" "subjects")))))
    (unless (and (equal version (gethash "apiVersion" object version))
                 (equal kind (gethash "kind" object kind)))
      (core-resource-error 400 "BadRequest" "Expected ~A ~A" version kind))
    (reject-unsupported-fields object (append '("apiVersion" "kind" "metadata") fields) kind)
    (validate-core-metadata metadata namespace name :allow-finalizers t
                            :name-test (when (or (rbac-resource-p resource)
                                                 ;; KEP-3257 signer-linked names carry colons.
                                                 (equal resource "clustertrustbundles"))
                                         #'path-segment-name-p))
    (setf (gethash "kind" object) kind (gethash "apiVersion" object) version)
    (if namespace (setf (gethash "namespace" metadata) namespace) (remhash "namespace" metadata))
    (cond
      ((equal resource "namespaces")
       (unless (dns-label-p (gethash "name" metadata))
         (core-resource-error 422 "Invalid" "Namespace name must be a DNS label"))
       (let ((spec (gethash "spec" object (core-object))))
         (reject-unsupported-fields spec '("finalizers") "Namespace.spec")
         (when (gethash "finalizers" spec)
           (bootstrap-string-array (gethash "finalizers" spec) "spec.finalizers"))
         (setf (gethash "spec" object) spec)
         (normalize-namespace-lifecycle
          object (and name store (gethash (core-resource-key "namespaces" nil name) (pod-store-resources store))))))
      ((equal resource "serviceaccounts")
       (multiple-value-bind (automount present) (gethash "automountServiceAccountToken" object)
         (when (and present (not (member automount '(t nil))))
           (core-resource-error 422 "Invalid" "automountServiceAccountToken must be boolean")))
       (dolist (field '("secrets" "imagePullSecrets"))
         (let ((refs (gethash field object #())))
           (unless (and (vectorp refs) (not (stringp refs)))
             (core-resource-error 422 "Invalid" "~A must be an array" field))
           (loop for ref across refs
                 unless (dns-subdomain-p (gethash "name" (require-object ref field)))
                   do (core-resource-error 422 "Invalid" "~A references require valid names" field)))))
      ((member resource '("roles" "clusterroles") :test #'equal)
       (when (eq 'null (gethash "rules" object)) (remhash "rules" object))
       (validate-rbac-rules (gethash "rules" object #()) (equal resource "clusterroles"))
       ;; Setting, changing or dropping an aggregationRule needs what upstream's does
       ;; (podster-g4nm.8): the reconciler copies whatever it selects with no identity.
       (confirm-rbac-role-grant-authorized
        store *authenticated-api-identity* (gethash "rules" object #())
        (equal resource "clusterroles") name namespace
        :aggregating (and (equal resource "clusterroles")
                          (or (hash-table-p (gethash "aggregationRule" object))
                              (let ((old (and name store (gethash (core-resource-key "clusterroles" nil name)
                                                                  (pod-store-resources store)))))
                                (and old (hash-table-p (gethash "aggregationRule" old)))))))
       (when (equal resource "clusterroles") (validate-cluster-role-aggregation-rule object)))
      ((equal resource "networkpolicies")
       ;; Validated as upstream's API does; the agent parses what it enforces into an np-spec.
       (let ((spec (gethash "spec" object)))
         (when (and spec (not (hash-table-p spec)))
           (core-resource-error 422 "Invalid" "NetworkPolicy spec must be an object"))
         ;; Upstream defaults a request as it decodes it, before validating it.
         (when spec
           (default-network-policy-spec spec)
           (validate-network-policy-spec spec))))
      ((equal resource "clusternetworkpolicies")
       (validate-cluster-network-policy object)
       (admit-gr8-user-cluster-object store resource object *authenticated-api-identity*))
      ((equal resource "securityprofiles")
       (validate-security-profile object))
      ((equal resource "sandboxprofiles")
       (validate-sandbox-profile object)
       (admit-gr8-user-cluster-object store resource object *authenticated-api-identity*))
      ((equal resource "gr8runs")
       (validate-gr8run object))
      ((member resource '("gatewayclasses" "gateways" "httproutes"
                          "tcproutes" "tlsroutes" "grpcroutes") :test #'equal)
       (validate-gateway-resource resource object)
       (when (gateway-status-resource-p resource)
         (normalize-gateway-status resource object name namespace store)))
      ((member resource '("issuers" "clusterissuers" "certificates" "certificaterequests" "challenges")
               :test #'equal)
       (validate-cert-manager-resource
        resource object
        (let ((old (and store name (ignore-errors (get-core-resource store resource namespace name)))))
          (and old (gethash "spec" old)))))
      ((equal resource "clustertrustbundles")
       (let ((spec (gethash "spec" object)))
         (when (and spec (not (hash-table-p spec)))
           (core-resource-error 422 "Invalid" "ClusterTrustBundle spec must be an object"))
         (let ((existing (and name store (gethash (core-resource-key "clustertrustbundles" nil name)
                                                   (pod-store-resources store)))))
           (validate-cluster-trust-bundle object existing)
           (confirm-cluster-trust-bundle-attest store object existing))))
      ((equal resource "podcertificaterequests")
       (let ((spec (gethash "spec" object)))
         (unless (hash-table-p spec)
           (core-resource-error 422 "Invalid" "PodCertificateRequest spec must be an object"))
         (unless (and (stringp (gethash "signerName" spec)) (plusp (length (gethash "signerName" spec))))
           (core-resource-error 422 "Invalid" "PodCertificateRequest spec.signerName is required"))))
      (t (validate-rbac-binding object (equal resource "clusterrolebindings"))
         (confirm-rbac-binding-authorized store *authenticated-api-identity*
                                          object (equal resource "clusterrolebindings") namespace)))
    object))

(defparameter *resource-discovery-names*
  '(("pods" ("po") ("all"))
    ("nodes" ("no"))
    ("namespaces" ("ns"))
    ("serviceaccounts" ("sa"))
    ("configmaps" ("cm"))
    ("services" ("svc") ("all"))
    ("endpoints" ("ep"))
    ("events" ("ev"))
    ("limitranges" ("limits"))
    ("persistentvolumes" ("pv"))
    ("persistentvolumeclaims" ("pvc"))
    ("replicationcontrollers" ("rc") ("all"))
    ("resourcequotas" ("quota"))
    ("deployments" ("deploy") ("all"))
    ("replicasets" ("rs") ("all"))
    ("daemonsets" ("ds") ("all"))
    ("statefulsets" ("sts") ("all"))
    ("jobs" () ("all"))
    ("cronjobs" ("cj") ("all"))
    ("componentstatuses" ("cs") ())
    ("horizontalpodautoscalers" ("hpa") ("all"))
    ("poddisruptionbudgets" ("pdb"))
    ("certificatesigningrequests" ("csr"))
    ("ingresses" ("ing"))
    ("ipaddresses" ("ip"))
    ("networkpolicies" ("netpol"))
    ("storageclasses" ("sc"))
    ("volumeattributesclasses" ("vac"))
    ("priorityclasses" ("pc"))
    ("customresourcedefinitions" ("crd" "crds") ("api-extensions"))
    ("apiservices" () ("api-extensions"))
    ("mutatingwebhookconfigurations" () ("api-extensions"))
    ("validatingwebhookconfigurations" () ("api-extensions"))
    ("validatingadmissionpolicies" () ("api-extensions"))
    ("validatingadmissionpolicybindings" () ("api-extensions"))
    ("mutatingadmissionpolicies" () ("api-extensions"))
    ("mutatingadmissionpolicybindings" () ("api-extensions"))
    ;; These two projects install as CRDs elsewhere; the names come from their manifests.
    ("gatewayclasses" ("gc") ("gateway-api"))
    ("gateways" ("gtw") ("gateway-api"))
    ("httproutes" () ("gateway-api"))
    ("tcproutes" () ("gateway-api"))
    ("tlsroutes" () ("gateway-api"))
    ("grpcroutes" () ("gateway-api"))
    ("issuers" () ("cert-manager"))
    ("clusterissuers" () ("cert-manager"))
    ("certificates" ("cert" "certs") ("cert-manager"))
    ("certificaterequests" ("cr" "crs") ("cert-manager"))
    ("challenges" () ("cert-manager" "cert-manager-acme")))
  "Each entry: resource, short names, categories, as Kubernetes v1.36 publishes them in
api/discovery. Clients resolve `kubectl get ns` and `kubectl get all` through these alone.")

(defun resource-discovery-entry (resource singular namespaced kind verbs)
  "Describe a top-level collection, leaving out empty short names and categories as upstream does."
  (let ((entry (core-object "name" resource "singularName" singular "namespaced" namespaced "kind" kind "verbs" verbs)))
    (destructuring-bind (&optional short-names categories) (rest (assoc resource *resource-discovery-names* :test #'equal))
      (when short-names (setf (gethash "shortNames" entry) (coerce short-names 'vector)))
      (when categories (setf (gethash "categories" entry) (coerce categories 'vector))))
    entry))

(defun core-resource-delete-collection-p (resource)
  "Report whether DELETE on RESOURCE's collection URL is served."
  (or (csr-resource-p resource) (storage-resource-p resource) (endpointslice-resource-p resource)
      (batch-resource-p resource) (budget-resource-p resource) (admission-config-resource-p resource)
      (policy-resource-p resource) (typed-api-resource-p resource) (networking-resource-p resource)
      (member resource '("configmaps" "secrets" "serviceaccounts" "roles" "rolebindings" "clusterroles" "clusterrolebindings"
                         "networkpolicies" "services" "podtemplates" "events" "horizontalpodautoscalers" "deployments"
                         "replicasets" "replicationcontrollers" "daemonsets" "statefulsets" "controllerrevisions"
                         "customresourcedefinitions" "clustertrustbundles" "podcertificaterequests"
                         "clusternetworkpolicies" "securityprofiles" "sandboxprofiles" "gr8runs")
              :test #'equal)))

(defun stored-resource-discovery (version)
  "Describe implemented durable collections in API VERSION for discovery."
  (coerce
   (loop for (resource kind api-version namespaced) in *stored-resource-types*
         when (equal api-version version)
           collect (resource-discovery-entry
                    resource (string-downcase kind) namespaced kind
                    (if (core-resource-delete-collection-p resource)
                        #("create" "delete" "deletecollection" "get" "list" "patch" "update" "watch")
                        #("create" "delete" "get" "list" "patch" "update" "watch"))))
   'vector))

(defun rbac-api-group ()
  "Describe the implemented rbac.authorization.k8s.io API group."
  (core-object "apiVersion" "v1" "kind" "APIGroup" "name" "rbac.authorization.k8s.io"
               "versions" (vector (core-object "groupVersion" "rbac.authorization.k8s.io/v1" "version" "v1"))
               "preferredVersion" (core-object "groupVersion" "rbac.authorization.k8s.io/v1" "version" "v1")))

(defun rbac-resources-response ()
  "Return discovery for the supported RBAC v1 resource collections."
  (json-response
   (core-object "apiVersion" "v1" "kind" "APIResourceList"
                "groupVersion" "rbac.authorization.k8s.io/v1"
                "resources" (stored-resource-discovery "rbac.authorization.k8s.io/v1"))))

(defun native-node-architecture ()
  "Return the Kubernetes architecture name of this native executable."
  (cond ((member :x86-64 *features*) "amd64")
        ((member :arm64 *features*) "arm64")
        (t (string-downcase (machine-type)))))

(defun node-resource-list (node &key allocatable)
  "Return a fresh list of NODE's measured and advertised resources."
  (let ((list (core-object)))
    (dolist (source (list (if allocatable (or (node-record-allocatable node) (node-record-capacity node))
                             (node-record-capacity node))
                         (node-record-extended-resources node)
                         ;; Capacity counts every device a plugin has, healthy or not (KEP-3573).
                         (and (not allocatable) (node-record-device-capacity node))))
      (when source
        (maphash (lambda (name value) (setf (gethash name list) value)) source)))
    list))

(defparameter +node-pressure-messages+
  '(("KubeletHasInsufficientMemory" . "kubelet has insufficient memory available")
    ("KubeletHasSufficientMemory" . "kubelet has sufficient memory available")
    ("KubeletHasDiskPressure" . "kubelet has disk pressure")
    ("KubeletHasNoDiskPressure" . "kubelet has no disk pressure")
    ("KubeletHasInsufficientPID" . "kubelet has insufficient PID available")
    ("KubeletHasSufficientPID" . "kubelet has sufficient PID available"))
  "The message a kubelet gives each node-pressure reason.")

(defun node-pressure-condition (type pressured true-reason false-reason)
  "A kubelet node-pressure condition (MemoryPressure/DiskPressure/PIDPressure):
True with TRUE-REASON when the agent reports PRESSURED, False with FALSE-REASON
otherwise, with the reasons and messages upstream kubelet uses."
  (let ((reason (if pressured true-reason false-reason)))
    (core-object "type" type
                 "status" (if pressured "True" "False")
                 "reason" reason
                 "message" (cdr (assoc reason +node-pressure-messages+ :test #'equal)))))

(defun node-ready-condition (node)
  "NODE's Ready condition, following its session lease. Its lastTransitionTime,
from which clients such as Headlamp derive uptime, is when the ready lease began,
or for a node that is not ready the last time it was heard from. There is no
lastHeartbeatTime: renewing the lease must not change the object clients see."
  (let* ((ready (node-record-ready-p node))
         (condition (core-object "type" "Ready"
                                 "status" (if ready "True" "False")
                                 "reason" (if ready "AgentReady" "AgentNotReady")
                                 "message" "Readiness follows the gr8s node session lease"))
         (since (if ready (node-record-ready-since node) (node-record-last-heartbeat node))))
    (when since
      (setf (gethash "lastTransitionTime" condition) (current-timestamp since)))
    condition))

(defun node-api-object (node)
  "Serialize a registered worker with readiness taken from its live lease."
  (let ((address (node-reported-address node)))
    (core-object
     "apiVersion" "v1" "kind" "Node"
     "metadata" (let ((metadata (core-object "name" (node-record-name node) "uid" (node-record-id node)
                                             "resourceVersion" (node-record-resource-version node)
                                             "labels" (node-labels node))))
                  (when (node-record-creation-timestamp node)
                    (setf (gethash "creationTimestamp" metadata) (node-record-creation-timestamp node)))
                  (when (node-record-annotations node)
                    (setf (gethash "annotations" metadata) (copy-core-object (node-record-annotations node))))
                  metadata)
     "spec" (let ((spec (core-object "unschedulable" (not (null (node-record-unschedulable node))))))
              (when (plusp (length (node-record-pod-cidr node)))
                (setf (gethash "podCIDR" spec) (node-record-pod-cidr node)
                      (gethash "podCIDRs" spec) (copy-seq (node-record-all-pod-cidrs node))))
              (let ((taints (node-effective-taints node)))
                (when (plusp (length taints))
                  (setf (gethash "taints" spec) (copy-core-object taints))))
              (when (node-record-provider-id node)
                (setf (gethash "providerID" spec) (node-record-provider-id node)))
              spec)
     "status" (or
               (and (node-record-api-only node)
                    (copy-core-object (or (node-record-api-status node) (core-object))))
               (let ((status
                   (core-object
                   "conditions" (vector (if (and (node-record-ready-p node) (node-record-runtime-down-message node))
                                            (core-object "type" "Ready" "status" "False" "reason" "KubeletNotReady"
                                                         "message" (node-record-runtime-down-message node))
                                            (node-ready-condition node))
                                        ;; The standard kubelet pressure conditions, driven by the
                                        ;; agent's last heartbeat so a pressured node is visible and
                                        ;; avoidable rather than silently Ready.
                                        (node-pressure-condition "MemoryPressure" (node-record-memory-pressure node)
                                                                 "KubeletHasInsufficientMemory" "KubeletHasSufficientMemory")
                                        (node-pressure-condition "DiskPressure" (node-record-disk-pressure node)
                                                                 "KubeletHasDiskPressure" "KubeletHasNoDiskPressure")
                                        (node-pressure-condition "PIDPressure" (node-record-pid-pressure node)
                                                                 "KubeletHasInsufficientPID" "KubeletHasSufficientPID"))
                   ;; A cloud controller manager's, once it wrote them; else the underlay's.
                   "addresses" (cond ((node-record-status-addresses node)
                                      (copy-core-object (node-record-status-addresses node)))
                                     ((and address (plusp (length address)))
                                      (vector (core-object "type" "InternalIP" "address" address)))
                                     (t #()))
                   "daemonEndpoints" (core-object "kubeletEndpoint" (core-object "Port" (node-record-kubelet-port node)))
                   ;; The bundled containerd enforces supplementalGroupsPolicy Strict, which the
                   ;; kubelet advertises so the scheduler and users know (KEP-3619).
                   "features" (cond ((node-record-api-only node) (core-object))
                                    ;; As the runtime said; an agent that hasn't, the bundled containerd.
                                    ((eq :unknown (node-record-supplemental-groups-policy node))
                                     (core-object "supplementalGroupsPolicy" t))
                                    (t (core-object "supplementalGroupsPolicy"
                                                    (node-record-supplemental-groups-policy node))))
                   "capacity" (node-resource-list node)
                   "allocatable" (node-resource-list node :allocatable t)
                   ;; What the node's agent reported. An agent too old to report its version
                   ;; shows none, rather than the control plane's: a node that hasn't been
                   ;; upgraded must not look as if it had (podster-igs).
                   "nodeInfo" (let ((info (core-object "operatingSystem" "linux"
                                                       "architecture" (or (node-record-agent-architecture node) (native-node-architecture))
                                                       "kubeletVersion" (or (node-record-agent-version node) "v0.0.0-unknown"))))
                                ;; KEP-2400: the swap its agent reported.
                                (when (gr8s.model::node-record-swap-capacity node)
                                  (setf (gethash "swap" info) (core-object "capacity" (gr8s.model::node-record-swap-capacity node))))
                                info))))
                 ;; The attachable volumes its agent has mounted, which aren't detached until it unmounts them.
                 ;; KEP-127, KEP-3857: what each of the runtime's handlers implements.
                 (when (node-record-runtime-handlers node)
                   (setf (gethash "runtimeHandlers" status)
                         (map 'vector (lambda (handler)
                                        (destructuring-bind (name recursive user-namespaces) handler
                                          (core-object "name" name
                                                       "features" (core-object "recursiveReadOnlyMounts" recursive
                                                                               "userNamespaces" user-namespaces))))
                              (node-record-runtime-handlers node))))
                 (when (node-record-volumes-in-use node)
                   (setf (gethash "volumesInUse" status) (coerce (node-record-volumes-in-use node) 'vector)))
                 ;; KEP-3756: the volumes attached to it, as upstream's attach/detach controller reports them.
                 (when (gr8s.model::node-record-volumes-attached node)
                   (setf (gethash "volumesAttached" status)
                         (map 'vector (lambda (entry) (core-object "name" (first entry) "devicePath" (second entry)))
                              (gr8s.model::node-record-volumes-attached node))))
                 ;; KEP-5328: what its agent implements of upstream's node feature registry.
                 (when (gr8s.model::node-record-declared-features node)
                   (setf (gethash "declaredFeatures" status)
                         (coerce (gr8s.model::node-record-declared-features node) 'vector)))
                 status)))))

(defun node-write-input (node method)
  "Return the requested Node object from a typed or JSON PUT, or a patch applied to NODE's view."
  (if (eq method :put)
      (core-resource-request-object "Node")
      (let* ((content-type (request-media-type))
             (apply-patch (equal content-type "application/apply-patch+yaml"))
             (patch (unless apply-patch (com.inuoe.jzon:parse (hunchentoot:raw-post-data :force-binary t))))
             (current (node-api-object node)))
        (cond (apply-patch
               (let ((*apply-update-manager* nil))
                 (apply-merge current (apply-read-configuration "nodes" nil (gethash "name" (gethash "metadata" current)))
                              "nodes" (apply-field-manager) (apply-force-p))))
              ((equal content-type "application/json-patch+json") (apply-core-json-patch current patch))
              ((member content-type '("application/merge-patch+json" "application/strategic-merge-patch+json") :test #'equal)
               (merge-json-object current (require-object patch "patch")))
              (t (core-resource-error 415 "UnsupportedMediaType" "Unsupported Node patch format"))))))

(defun node-write-provider-id (spec)
  "The spec.providerID a Node write asks for, or NIL for none."
  (let ((value (gethash "providerID" spec)))
    (cond ((member value '(nil null "") :test #'equal) nil)
          ((stringp value) value)
          (t (core-resource-error 400 "BadRequest" "spec.providerID must be a string")))))

(defun validate-node-provider-id-update (spec node)
  "Refuse a write that changes or clears NODE's providerID once set, as upstream's
   ValidateNodeUpdate does; setting one where there was none is allowed."
  (let ((old (node-record-provider-id node))
        (new (node-write-provider-id spec)))
    (when old
      (cond ((null new)
             (core-resource-error 422 "Invalid" "spec.providerID: Invalid value: null: field cannot be cleared once set"))
            ((not (equal old new))
             (core-resource-error 422 "Invalid" "spec.providerID: Invalid value: null: field cannot be modified once set"))))))

(defun validate-node-write (input node)
  "Refuse Node changes gr8s could not enforce, and return the requested labels and annotations."
  (let* ((metadata (require-object (gethash "metadata" input) "metadata"))
         (spec (gethash "spec" input (core-object)))
         (labels (gethash "labels" metadata))
         (annotations (gethash "annotations" metadata))
         (builtin (node-builtin-labels node))
         (custom (core-object)))
    (unless (equal "Node" (gethash "kind" input "Node")) (core-resource-error 400 "BadRequest" "Expected v1 Node"))
    (when (and (gethash "name" metadata) (not (equal (node-record-name node) (gethash "name" metadata))))
      (core-resource-error 400 "BadRequest" "metadata.name does not match the request name"))
    (when (and (gethash "uid" metadata) (not (equal (node-record-id node) (gethash "uid" metadata))))
      (core-resource-error 409 "Conflict" "metadata.uid does not match the stored Node"))
    (validate-node-taints spec)
    (when (and (gethash "podCIDR" spec) (not (equal (gethash "podCIDR" spec) (node-record-pod-cidr node))))
      (core-resource-error 422 "Invalid" "spec.podCIDR is immutable"))
    (validate-node-provider-id-update spec node)
    (when (member labels '(nil null)) (setf labels (core-object)))
    (when (member annotations '(nil null)) (setf annotations (core-object)))
    (validate-core-metadata (core-object "name" "node" "labels" labels "annotations" annotations) nil nil)
    (maphash (lambda (key value)
               (unless (equal value (gethash key labels))
                 (core-resource-error 422 "Invalid" "Node label ~A is derived from the node and cannot change" key)))
             builtin)
    (maphash (lambda (key value) (unless (nth-value 1 (gethash key builtin)) (setf (gethash key custom) value))) labels)
    (values custom annotations)))

(defun node-write-taints (input current)
  "Return INPUT's taints as stored, keeping the time a surviving taint was added. The taints
CURRENT's state calls for are shown with its own but not stored: a write that hands them back,
as kubectl's patches of the Node it read do, leaves them to follow that state."
  (let* ((spec (gethash "spec" input (core-object)))
         (requested (let ((value (gethash "taints" spec))) (if (member value '(nil null)) #() value)))
         (derived (node-lifecycle-taints current))
         (requested (remove-if (lambda (taint)
                                 (and (hash-table-p taint)
                                      (taint-identity-member-p taint derived)
                                      (not (taint-identity-member-p taint (node-record-taints current)))))
                               requested)))
    (map 'vector
         (lambda (taint)
           (let ((copy (copy-core-object taint))
                 (old (find-if (lambda (existing)
                                 (and (equal (gethash "key" existing) (gethash "key" taint))
                                      (equal (gethash "effect" existing) (gethash "effect" taint))))
                               (node-record-taints current))))
             (when (and old (gethash "timeAdded" old)) (setf (gethash "timeAdded" copy) (gethash "timeAdded" old)))
             (when (and (equal "NoExecute" (gethash "effect" copy)) (not (gethash "timeAdded" copy)))
               (setf (gethash "timeAdded" copy) (current-timestamp)))
             copy))
         requested)))

;;; A Node the server itself operates, such as a browser node (podster-57fv), gets
;;; its labels and taints from the server rather than through the API.
(defun set-node-labels-and-taints (store name labels taints)
  "Merge LABELS (a hash of key -> value; derived labels are left alone) into NAME's
labels and replace its taints with TAINTS (a vector of taint objects), as an API write
would: persisted, published, and replicated. Signals NotFound when NAME isn't
registered. Returns the node record."
  (with-store-lock (store)
    (let ((current (get-node-unlocked store name)))
      (unless current (core-resource-error 404 "NotFound" "nodes \"~A\" not found" name))
      (let ((updated (copy-node-record current))
            (merged (copy-core-object (or (node-record-labels current) (core-object))))
            (builtin (node-builtin-labels current)))
        (when labels
          (maphash (lambda (key value)
                     (unless (nth-value 1 (gethash key builtin)) (setf (gethash key merged) value)))
                   labels))
        (setf (node-record-labels updated) merged
              (node-record-taints updated) (copy-core-object (or taints #())))
        (let ((old (node-api-object current)))
          (persist-node store updated)
          (setf (node-record-labels current) (node-record-labels updated)
                (node-record-taints current) (node-record-taints updated))
          (publish-node-change-unlocked store old current)
          (note-node-desired-change store current)
          current)))))

(defun validate-node-status-addresses (status)
  "STATUS's addresses as stored: each a {type, address} pair of strings, none
   repeated, as upstream's ValidateNode requires. Returns a fresh vector, or NIL
   when STATUS has none."
  (let ((addresses (and (hash-table-p status) (gethash "addresses" status))))
    (cond
      ((member addresses '(nil null)) nil)
      ((or (stringp addresses) (not (vectorp addresses)))
       (core-resource-error 400 "BadRequest" "status.addresses must be a list"))
      (t
       (let ((seen nil))
         (map 'vector
              (lambda (address index)
                (let ((type (and (hash-table-p address) (gethash "type" address)))
                      (value (and (hash-table-p address) (gethash "address" address))))
                  (unless (and (stringp type) (stringp value))
                    (core-resource-error 400 "BadRequest"
                                         "status.addresses[~D] needs a string type and address" index))
                  (when (member (cons type value) seen :test #'equal)
                    (core-resource-error 422 "Invalid"
                                         "status.addresses[~D]: Duplicate value: {\"type\":~S,\"address\":~S}"
                                         index type value))
                  (push (cons type value) seen)
                  (core-object "type" type "address" value)))
              addresses
              (loop for index below (length addresses) collect index)))))))

(defun update-node-status-addresses (store name addresses)
  "Keep ADDRESSES (from VALIDATE-NODE-STATUS-ADDRESSES) as agent Node NAME's
   status.addresses, which a cloud controller manager writes; NIL goes back to the
   underlay's. A write that hands back the addresses the Node shows changes
   nothing, so a status patch about something else doesn't freeze the derived
   ones. A Node created through the API is left alone. Returns T when it changed."
  (with-store-lock (store)
    (let ((current (get-node-unlocked store name)))
      (when (and current (not (node-record-api-only current))
                 (not (workload-equal-p
                       (or addresses #())
                       (gethash "addresses" (gethash "status" (node-api-object current)))))
                 (not (workload-equal-p addresses (node-record-status-addresses current))))
        (let ((updated (copy-node-record current))
              (old (node-api-object current)))
          (setf (node-record-status-addresses updated) addresses)
          (persist-node store updated)
          (setf (node-record-status-addresses current) addresses)
          (publish-node-change-unlocked store old current)
          t)))))

(defun write-node-response (store name method)
  "Apply a Node update or patch to its durable labels and annotations."
  (let* ((node (get-node store name)) (input (require-object (node-write-input node method) "Node"))
         (expected (gethash "resourceVersion" (require-object (gethash "metadata" input) "metadata")))
         (dry-run (core-resource-dry-run-p)))
    (multiple-value-bind (labels annotations) (validate-node-write input node)
      (json-response
       (node-api-object
        (with-store-lock (store)
          (let ((current (get-node-unlocked store name)))
            (unless (and current (equal (node-record-id current) (node-record-id node)))
              (core-resource-error 409 "Conflict" "The Node was replaced"))
            (when (and (stringp expected) (plusp (length expected))
                       (not (equal expected (node-record-resource-version current))))
              (core-resource-error 409 "Conflict" "The Node was modified; apply your changes to the latest version"))
            (let ((updated (copy-node-record current)))
              (setf (node-record-labels updated) (copy-core-object labels)
                    (node-record-annotations updated) (copy-core-object annotations)
                    (node-record-taints updated) (node-write-taints input current)
                    (node-record-unschedulable updated)
                    (eq t (gethash "unschedulable" (gethash "spec" input (core-object))))
                    (node-record-provider-id updated)
                    (or (node-record-provider-id current)
                        (node-write-provider-id (gethash "spec" input (core-object)))))
              (cond
                ((and (workload-equal-p labels (or (node-record-labels current) (core-object)))
                      (workload-equal-p annotations (or (node-record-annotations current) (core-object)))
                      (workload-equal-p (node-record-taints updated) (node-record-taints current))
                      (eq (node-record-unschedulable updated) (node-record-unschedulable current))
                      (equal (node-record-provider-id updated) (node-record-provider-id current)))
                 current)
                (dry-run updated)
                (t
                 (let ((old (node-api-object current)))
                   (persist-node store updated)
                   ;; Other holders keep this record, as with readiness updates.
                   (setf (node-record-labels current) (node-record-labels updated)
                         (node-record-annotations current) (node-record-annotations updated)
                         (node-record-taints current) (node-record-taints updated)
                         (node-record-unschedulable current) (node-record-unschedulable updated)
                         (node-record-provider-id current) (node-record-provider-id updated))
                   (publish-node-change-unlocked store old current)
                   (note-node-desired-change store current)   ; desired API write (8ia.4)
                   current)))))))))))

(defun nodes-api-response (store &optional name)
  "Return the actual registered worker list, a watch of it, or one node by NAME."
  (cond
    (name (json-response (node-api-object (get-node store name))))
    ((true-parameter-p (hunchentoot:parameter "watch")) (node-watch-response store))
    (t (let* ((limit-text (hunchentoot:parameter "limit"))
              (limit (and limit-text (ignore-errors (parse-integer limit-text)))))
         (when (and limit-text (not (and limit (>= limit 0))))
           (core-resource-error 400 "BadRequest" "Invalid limit"))
         (json-response (node-list-page store (hunchentoot:parameter "labelSelector")
                                        (hunchentoot:parameter "fieldSelector")
                                        (hunchentoot:parameter "resourceVersion")
                                        (hunchentoot:parameter "resourceVersionMatch")
                                        :limit limit :continuation (hunchentoot:parameter "continue")))))))
