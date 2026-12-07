;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Compute the files a ConfigMap, Secret, downwardAPI or projected volume should
;;;; contain, then reconcile them into its directory: changed files are replaced
;;;; atomically and vanished ones removed, so running containers see live updates.
;;;; Mounts are read-only, so only the agent ever writes these directories.

(in-package #:gr8s.kubelet)

(defun go-quoted-string (text)
  "Quote TEXT as Go's %q does for the characters Kubernetes metadata can contain."
  (with-output-to-string (out)
    (write-char #\" out)
    (loop for character across text
          do (case character
               (#\" (write-string "\\\"" out))
               (#\\ (write-string "\\\\" out))
               (#\Newline (write-string "\\n" out))
               (#\Tab (write-string "\\t" out))
               (#\Return (write-string "\\r" out))
               (t (write-char character out))))
    (write-char #\" out)))

(defun format-downward-map (map)
  "Render labels or annotations as sorted key=\"value\" lines, as Kubernetes does."
  (let ((keys (sort (and map (loop for key being the hash-keys of map collect key)) #'string<)))
    (format nil "~{~A~^~%~}"
            (mapcar (lambda (key) (format nil "~A=~A" key (go-quoted-string (gethash key map)))) keys))))

(defun downward-field-value (pod path)
  "Return the text of a validated metadata field reference."
  (let ((metadata (gethash "metadata" (pod-to-object pod)))
        (subscript (pod-metadata-subscript-reference path)))
    (cond (subscript (gethash (cdr subscript) (gethash (car subscript) metadata (core-object)) ""))
          ((equal path "metadata.name") (pod-name pod))
          ((equal path "metadata.namespace") (pod-namespace pod))
          ((equal path "metadata.uid") (pod-uid pod))
          ((equal path "metadata.labels") (format-downward-map (gethash "labels" metadata)))
          ((equal path "metadata.annotations") (format-downward-map (gethash "annotations" metadata)))
          (t (error 'runtime-error :message (format nil "Unsupported downward field ~A" path))))))

(defun node-allocatable-cpu ()
  "Return this node's online CPU count."
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "sysconf" (function sb-alien:long sb-alien:int)) 84))

(defun node-allocatable-memory ()
  "Return this node's total memory in bytes."
  (with-open-file (in #P"/proc/meminfo")
    (loop for line = (read-line in nil) while line
          when (uiop:string-prefix-p "MemTotal:" line)
            return (* 1024 (parse-integer line :start (length "MemTotal:") :junk-allowed t))
          finally (error 'runtime-error :message "Could not read node memory"))))

(defun container-quantity-nanos (quantity)
  "Return QUANTITY in exact billionths, large enough for any node's memory."
  (container-quantity-integer quantity :scale -9 :maximum (expt 10 40)))

(defun downward-resource-value (pod reference)
  "Return a resource value divided by its divisor and rounded up, as text.
An unset limit reports node allocatable, as a Pod with no limit can use all of it."
  (let* ((resource (gethash "resource" reference))
         (dot (position #\. resource))
         (kind (subseq resource 0 dot)) (name (subseq resource (1+ dot)))
         (spec (gethash "spec" (pod-to-object pod)))
         (container (find (gethash "containerName" reference)
                          (concatenate 'vector (gethash "initContainers" spec #()) (gethash "containers" spec))
                          :test #'equal :key (lambda (object) (gethash "name" object))))
         ;; A container without a limit of its own has the Pod's, as the kubelet merges them.
         (declared (and container (container-resource-quantity (container-with-pod-level-limits spec container) kind name)))
         (nanos (cond (declared (container-quantity-nanos declared))
                      ((or (equal kind "requests") (hugepage-size name)) 0)
                      ((equal name "cpu") (* (node-allocatable-cpu) (expt 10 9)))
                      ((equal name "ephemeral-storage") (* (or (filesystem-capacity-bytes "/var/lib") 0) (expt 10 9)))
                      (t (* (node-allocatable-memory) (expt 10 9)))))
         (text (gethash "divisor" reference))
         (divisor (and text (container-quantity-nanos (parse-container-quantity text)))))
    (write-to-string (ceiling nanos (if (member divisor '(nil 0)) (expt 10 9) divisor)))))

(defun downward-volume-files (pod items default-mode)
  "Return (path bytes mode) entries for downward API ITEMS."
  (loop for item across items
        for field = (gethash "fieldRef" item)
        for text = (if field
                       (downward-field-value pod (gethash "fieldPath" field))
                       (downward-resource-value pod (gethash "resourceFieldRef" item)))
        collect (list (gethash "path" item) (trivial-utf-8:string-to-utf-8-bytes text)
                      (gethash "mode" item default-mode))))

(defun object-volume-files (runtime pod resource source name default-mode)
  "Return (path bytes mode) entries for a ConfigMap or Secret source named NAME."
  (let* ((optional (eq t (gethash "optional" source)))
         (object (handler-case (get-core-resource (containerd-runtime-resource-store runtime)
                                                  resource (pod-namespace pod) name)
                   (kubernetes-error (condition)
                     (unless (and optional (= 404 (kubernetes-error-status-code condition)))
                       (error condition)))))
         (data (pod-volume-data resource object))
         (items (gethash "items" source))
         (selected (if (and items (plusp (length items)))
                       (coerce items 'list)
                       (loop for key being the hash-keys of data
                             collect (core-object "key" key "path" key)))))
    (loop for item in selected
          for key = (gethash "key" item)
          for bytes = (gethash key data)
          do (unless (or bytes optional)
               (error 'runtime-error :message (format nil "Volume ~A lacks key ~A" name key)))
          when bytes
            collect (list (gethash "path" item) bytes (gethash "mode" item default-mode)))))

;;; podCertificate projected source (KEP-4317). The node generates the pod's
;;; keypair locally, so the private key never leaves it, and reports only the
;;; public key to the control plane (in its NodeStatus) as a claim. The control
;;; plane turns each claim into a PodCertificateRequest, a signer fills
;;; status.certificateChain, and the signed request is projected back to the
;;; node, which then writes the credential bundle. Until the request is signed
;;; the volume stays unmaterialized, so the pod stays Pending and is retried.

(defparameter +pod-certificate-default-max-expiration-seconds+ 86400
  "The lifetime a node requests when a podCertificate source names none. The
   kubelet always sets maxExpirationSeconds, and signers dereference it, so it
   must never be absent (the signer caps it to its own maximum).")

(defun build-pod-certificate-request (&key name namespace signer-name pkix-public-key stub-pkcs10-request
                                           pod-name pod-uid service-account-name service-account-uid
                                           node-name node-uid max-expiration-seconds
                                           unverified-user-annotations)
  "Build a PodCertificateRequest object (certificates.k8s.io/v1, GA in Kubernetes
   1.37) for a pod's podCertificate volume: the stub PKCS#10 request the pod's key
   signed (base64 DER), which carries the public key v1 signers read, plus the
   pod/SA/node identity the signer checks, and any signer-domain pod annotations
   the signer reads via unverifiedUserAnnotations. A legacy claim without a stub
   may instead supply the deprecated v1beta1 PKIX public-key field."
  ;; Every spec string must be a string, never NIL: gr8s serializes NIL as JSON
  ;; false, which a typed client (the signer's PodCertificateRequest watch)
  ;; cannot decode into a string field. The node often cannot resolve the SA or
  ;; node UID (ServiceAccounts are not projected to it), so coerce to "".
  (let ((spec (core-object "signerName" (or signer-name "")
                           "podName" (or pod-name "") "podUID" (or pod-uid "")
                           "serviceAccountName" (or service-account-name "")
                           "serviceAccountUID" (or service-account-uid "")
                           "nodeName" (or node-name "") "nodeUID" (or node-uid ""))))
    ;; Kubernetes validates these representations as an exclusive choice. New
    ;; v1 kubelets send the signed stub; retain PKIX only for old node claims.
    (if (and (stringp stub-pkcs10-request) (plusp (length stub-pkcs10-request)))
        (setf (gethash "stubPKCS10Request" spec) stub-pkcs10-request)
        (setf (gethash "pkixPublicKey" spec) (or pkix-public-key "")))
    (when max-expiration-seconds
      (setf (gethash "maxExpirationSeconds" spec) max-expiration-seconds))
    (when (and unverified-user-annotations (plusp (hash-table-count unverified-user-annotations)))
      (setf (gethash "unverifiedUserAnnotations" spec) unverified-user-annotations))
    (core-object "apiVersion" "certificates.k8s.io/v1" "kind" "PodCertificateRequest"
                 "metadata" (core-object "name" name "namespace" namespace)
                 "spec" spec)))

(defparameter +pod-certificate-key-type+ "ECDSAP256"
  "The podCertificate keyType a source that names none gets (KEP-4317).")

(defparameter +pod-certificate-ec-curves+
  '(("ECDSAP256" :secp256r1 (1 2 840 10045 3 1 7) :sha256 (1 2 840 10045 4 3 2))
    ("ECDSAP384" :secp384r1 (1 3 132 0 34) :sha384 (1 2 840 10045 4 3 3))
    ("ECDSAP521" :secp521r1 (1 3 132 0 35) :sha512 (1 2 840 10045 4 3 4)))
  "For each ECDSA keyType: ironclad's curve, the curve's OID, and the digest and signature OID
its stub request is signed with, as Go's x509 picks them.")

(defparameter +ed25519-oid+ '(1 3 101 112))

(defparameter +sha256-digest-info-prefix+
  (coerce #(#x30 #x31 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65 #x03 #x04 #x02 #x01 #x05 #x00 #x04 #x20)
          '(simple-array (unsigned-byte 8) (*)))
  "The DER DigestInfo prefix of a SHA-256 digest, for PKCS#1 v1.5 signatures.")

(defun generate-rsa-key (bits)
  "A plist (:type :rsa :n :e :d :p :q) for a fresh BITS-bit RSA key with exponent 65537.
ironclad's own generator picks a random exponent, which Go refuses to load."
  (let ((e 65537) (half (floor bits 2)))
    (flet ((prime (size)
             (loop for prime = (ironclad::generate-prime size)
                   when (= 1 (gcd e (1- prime))) return prime)))
      (loop for p = (prime (- bits half))
            for q = (prime half)
            for n = (* p q)
            when (and (/= p q) (= bits (integer-length n)))
              return (list :type :rsa :n n :e e :p p :q q
                           :d (ironclad::modular-inverse e (* (1- p) (1- q))))))))

(defun generate-pod-certificate-key (key-type)
  "A fresh key of the podCertificate KEY-TYPE, as a plist with :type :rsa, :ec or :ed25519."
  (let ((ec (assoc key-type +pod-certificate-ec-curves+ :test #'equal)))
    (cond (ec
           (multiple-value-bind (private public) (ironclad:generate-key-pair (second ec))
             (list :type :ec :key-type key-type :private private :public public)))
          ((equal key-type "ED25519")
           (multiple-value-bind (private public) (ironclad:generate-key-pair :ed25519)
             (list :type :ed25519 :private private :public public)))
          ((equal key-type "RSA3072") (generate-rsa-key 3072))
          ((equal key-type "RSA4096") (generate-rsa-key 4096))
          (t (error "podCertificate keyType ~A is not supported" key-type)))))

(defun pod-certificate-key-from-ironclad (private-key public-key)
  "The key plist for an ironclad P-256 key pair."
  (list :type :ec :key-type "ECDSAP256" :private private-key :public public-key))

(defun der-integer (value) (pure-tls/acme::encode-integer value))

(defun pod-certificate-key-spki (key)
  "KEY's PKIX SubjectPublicKeyInfo DER."
  (ecase (getf key :type)
    (:ec (pure-tls/acme::encode-sequence
          (pure-tls/acme::encode-sequence
           (pure-tls/acme::encode-oid pure-tls/acme::*oid-ec-public-key*)
           (pure-tls/acme::encode-oid (third (assoc (getf key :key-type) +pod-certificate-ec-curves+ :test #'equal))))
          (pure-tls/acme::encode-bit-string (getf (ironclad:destructure-public-key (getf key :public)) :y))))
    (:ed25519 (pure-tls/acme::encode-sequence
               (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid +ed25519-oid+))
               (pure-tls/acme::encode-bit-string (getf (ironclad:destructure-public-key (getf key :public)) :y))))
    (:rsa (pure-tls/acme::encode-sequence
           (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid pure-tls/acme::*oid-rsa-encryption*)
                                           (pure-tls/acme::encode-null))
           (pure-tls/acme::encode-bit-string
            (pure-tls/acme::encode-sequence (der-integer (getf key :n)) (der-integer (getf key :e))))))))

(defun pod-certificate-key-pkcs8-pem (key)
  "KEY as PKCS#8 with PEM block type \"PRIVATE KEY\" -- the form KEP-4317 credential bundles use,
as Go's x509.MarshalPKCS8PrivateKey writes it. Strict loaders (Agent Substrate's credential
reader) accept only PKCS#8."
  (pure-tls/acme::wrap-pem
   "PRIVATE KEY"
   (ecase (getf key :type)
     (:ec
      (let* ((data (ironclad:destructure-private-key (getf key :private)))
             ;; Inner SEC1 ECPrivateKey; the curve lives in the PKCS#8 algorithm, so
             ;; omit the [0] parameters and keep only the optional [1] public key.
             (sec1 (pure-tls/acme::encode-sequence
                    (pure-tls/acme::encode-integer 1)
                    (pure-tls/acme::encode-octet-string (getf data :x))
                    (pure-tls/acme::encode-context-tag 1 (pure-tls/acme::encode-bit-string (getf data :y))))))
        (pure-tls/acme::encode-sequence
         (pure-tls/acme::encode-integer 0)
         (pure-tls/acme::encode-sequence
          (pure-tls/acme::encode-oid pure-tls/acme::*oid-ec-public-key*)
          (pure-tls/acme::encode-oid (third (assoc (getf key :key-type) +pod-certificate-ec-curves+ :test #'equal))))
         (pure-tls/acme::encode-octet-string sec1))))
     (:ed25519
      (pure-tls/acme::encode-sequence
       (pure-tls/acme::encode-integer 0)
       (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid +ed25519-oid+))
       ;; CurvePrivateKey ::= OCTET STRING, the 32-byte seed (RFC 8410)
       (pure-tls/acme::encode-octet-string
        (pure-tls/acme::encode-octet-string (getf (ironclad:destructure-private-key (getf key :private)) :x)))))
     (:rsa
      (destructuring-bind (&key n e d p q &allow-other-keys) key
        (pure-tls/acme::encode-sequence
         (pure-tls/acme::encode-integer 0)
         (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid pure-tls/acme::*oid-rsa-encryption*)
                                         (pure-tls/acme::encode-null))
         (pure-tls/acme::encode-octet-string
          (pure-tls/acme::encode-sequence
           (der-integer 0) (der-integer n) (der-integer e) (der-integer d) (der-integer p) (der-integer q)
           (der-integer (mod d (1- p))) (der-integer (mod d (1- q)))
           (der-integer (ironclad::modular-inverse q p))))))))))

(defun ec-private-key-pkcs8-pem (private-key)
  "Encode an ironclad P-256 PRIVATE-KEY as PKCS#8 (\"PRIVATE KEY\")."
  (pod-certificate-key-pkcs8-pem
   (list :type :ec :key-type "ECDSAP256" :private private-key)))

(defun rsa-pkcs1v15-sha256-sign (key bytes)
  "BYTES signed with the RSA KEY plist, RSASSA-PKCS1-v1_5 over SHA-256."
  (let* ((n (getf key :n))
         (size (ceiling (integer-length n) 8))
         (digest-info (concatenate '(vector (unsigned-byte 8)) +sha256-digest-info-prefix+
                                   (ironclad:digest-sequence :sha256 bytes)))
         (padding (- size (length digest-info) 3))
         (encoded (concatenate '(vector (unsigned-byte 8)) #(0 1)
                               (make-array padding :initial-element #xff) #(0) digest-info)))
    (ironclad:integer-to-octets (ironclad:expt-mod (ironclad:octets-to-integer encoded) (getf key :d) n)
                                :n-bits (* 8 size))))

(defun pod-certificate-key-sign (key bytes)
  "(values signature algorithm-identifier-der) for BYTES signed with KEY, using the algorithm
Go's x509.CreateCertificateRequest picks for the key."
  (ecase (getf key :type)
    (:ec
     (destructuring-bind (curve oid digest signature-oid)
         (rest (assoc (getf key :key-type) +pod-certificate-ec-curves+ :test #'equal))
       (declare (ignore curve oid))
       (values (pure-tls::encode-ecdsa-signature-der
                (ironclad:sign-message (getf key :private) (ironclad:digest-sequence digest bytes)))
               (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid signature-oid)))))
    (:ed25519
     (values (ironclad:sign-message (getf key :private) bytes)
             (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid +ed25519-oid+))))
    (:rsa
     (values (rsa-pkcs1v15-sha256-sign key bytes)
             (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid pure-tls/acme::*oid-sha256-with-rsa*)
                                             (pure-tls/acme::encode-null))))))

(defun pod-certificate-stub-pkcs10-request (key &optional public-key)
  "The DER PKCS#10 request a kubelet sends as stubPKCS10Request: an empty subject
   and no attributes, carrying KEY's public key and signed with KEY, so a signer
   can read the key and check possession of it. Upstream's kubelet makes the same
   request from an empty template. KEY is a key plist, or an ironclad P-256
   private key with its PUBLIC-KEY."
  (let* ((key (if (listp key) key (pod-certificate-key-from-ironclad key public-key)))
         (info (pure-tls/acme::encode-sequence
                (pure-tls/acme::encode-integer 0)
                (pure-tls/acme::encode-sequence)
                (pod-certificate-key-spki key)
                ;; attributes [0] IMPLICIT SET OF Attribute, here empty
                (pure-tls/acme::encode-context-tag 0 (make-array 0 :element-type '(unsigned-byte 8))))))
    (multiple-value-bind (signature algorithm) (pod-certificate-key-sign key info)
      (pure-tls/acme::encode-sequence info algorithm (pure-tls/acme::encode-bit-string signature)))))

(defun pod-certificate-credential-bundle (private-key-pem certificate-chain-pem)
  "The credentialBundlePath contents for a signed pod certificate: the PEM
   private key followed by the issued PEM certificate chain (KEP-4317)."
  (let ((key (if (uiop:string-suffix-p private-key-pem (string #\Newline))
                 private-key-pem
                 (concatenate 'string private-key-pem (string #\Newline)))))
    (concatenate 'string key certificate-chain-pem)))

(defun pod-certificate-request-name (pod source)
  "A deterministic PodCertificateRequest name for POD's podCertificate SOURCE,
   so retries reuse the one request rather than creating duplicates. It binds to
   this pod incarnation and the source's signer and output paths."
  (let ((digest (ironclad:byte-array-to-hex-string
                 (ironclad:digest-sequence
                  :sha256 (trivial-utf-8:string-to-utf-8-bytes
                           (format nil "~A|~A|~A|~A|~A"
                                   (pod-uid pod) (gethash "signerName" source "")
                                   (gethash "credentialBundlePath" source "")
                                   (gethash "keyPath" source "")
                                   (gethash "certificateChainPath" source "")))))))
    (format nil "~A-~A"
            (let ((name (pod-name pod)) (limit 200)) (if (> (length name) limit) (subseq name 0 limit) name))
            (subseq digest 0 16))))

(defun make-pod-certificate-key-material (store pod source name generation)
  "Generate a fresh key of POD's podCertificate SOURCE's keyType and the
   PodCertificateRequest claim NAME asks the control plane for."
  (let ((key (generate-pod-certificate-key (gethash "keyType" source +pod-certificate-key-type+))))
    (let* ((spec (gethash "spec" (pod-to-object pod)))
           (sa-name (or (gethash "serviceAccountName" spec) "default"))
           (sa (ignore-errors (get-core-resource store "serviceaccounts" (pod-namespace pod) sa-name))))
      (list :pod (pod-uid pod) :name name :namespace (pod-namespace pod) :generation generation
            :private-key-pem (pod-certificate-key-pkcs8-pem key)
            :claim (list :name name :namespace (pod-namespace pod)
                         :signer-name (gethash "signerName" source)
                         :pkix-public-key ""
                         :stub-pkcs10-request (ag-grpc:base64-encode
                                               (pod-certificate-stub-pkcs10-request key))
                         :pod-name (pod-name pod) :pod-uid (pod-uid pod)
                         :service-account-name sa-name
                         :service-account-uid (and sa (gethash "uid" (gethash "metadata" sa)))
                         :max-expiration-seconds
                         (gethash "maxExpirationSeconds" source
                                  +pod-certificate-default-max-expiration-seconds+))))))

(defun ensure-pod-certificate-key-material (store pod source)
  "Return the node-generated key material for POD's podCertificate SOURCE,
   generating a key of its keyType on first use and caching it so the private
   key stays on the node and the public key in its claim never changes. The
   cached entry also carries the control plane's PodCertificateRequest claim."
  (let* ((name (pod-certificate-request-name pod source))
         (cache-key (list (pod-uid pod) name))
         (cache (pod-store-pod-certificates store)))
    (or (bt:with-lock-held ((pod-store-credential-lock store)) (gethash cache-key cache))
        (progn
          (let ((material (make-pod-certificate-key-material store pod source name 0)))
            (bt:with-lock-held ((pod-store-credential-lock store))
              ;; Another thread may have generated one first; keep whichever is stored.
              (or (gethash cache-key cache) (setf (gethash cache-key cache) material))))))))

(defun pod-certificate-issued (store material)
  "Return (values chain request) for MATERIAL's PodCertificateRequest once a signer has issued it."
  (let* ((pcr (ignore-errors (get-core-resource store "podcertificaterequests" (getf material :namespace)
                                                (getf material :name))))
         (chain (and pcr (gethash "certificateChain" (gethash "status" pcr (core-object))))))
    (values (and (stringp chain) (plusp (length chain)) chain) pcr)))

(defun rotate-pod-certificate-key-material (store pod source material pcr)
  "Once MATERIAL's certificate has passed its beginRefreshAt, request the next one under a fresh
   key, as upstream's kubelet does, and switch to it when it is issued (KEP-4317). Returns the
   material to serve: MATERIAL until the next certificate exists, then the next."
  (let ((begin (gethash "beginRefreshAt" (gethash "status" pcr (core-object)))))
    (if (not (and (stringp begin) (string>= (current-timestamp) begin)))
        material
        (let* ((cache (pod-store-pod-certificates store))
               (cache-key (list (pod-uid pod) (pod-certificate-request-name pod source)))
               (next (or (getf material :next)
                         (let* ((generation (1+ (getf material :generation 0)))
                                (fresh (make-pod-certificate-key-material
                                        store pod source
                                        (format nil "~A-~D" (pod-certificate-request-name pod source) generation)
                                        generation)))
                           (bt:with-lock-held ((pod-store-credential-lock store))
                             (let ((current (gethash cache-key cache)))
                               (or (getf current :next)
                                   (progn (setf (gethash cache-key cache) (append (list :next fresh) current))
                                          fresh))))))))
          (if (pod-certificate-issued store next)
              (bt:with-lock-held ((pod-store-credential-lock store))
                (setf (gethash cache-key cache) next))
              material)))))

(defun pod-certificate-request-failure (pcr)
  "A human-readable message if PCR carries a True Denied or Failed condition, else NIL."
  (let ((status (gethash "status" pcr (core-object))))
    (dolist (type '("Denied" "Failed"))
      (let ((condition (find type (gethash "conditions" status #())
                             :test #'equal :key (lambda (c) (gethash "type" c)))))
        (when (and condition (equal "True" (gethash "status" condition)))
          (return (format nil "~A: ~A" type (gethash "message" condition ""))))))))

(defun pod-certificate-volume-files (runtime pod source default-mode)
  "Return the files for a podCertificate projected SOURCE (KEP-4317). The node
   caches the pod's keypair and leaves its PodCertificateRequest claim where the
   NodeStatus reporter will send it, then reads the request back from its local
   store. Until a signer has filled status.certificateChain it signals a
   runtime-error, so the volume stays unmaterialized and the pod stays Pending."
  (let ((key-type (gethash "keyType" source +pod-certificate-key-type+)))
    (unless (member key-type +pod-certificate-key-types+ :test #'equal)
      (error 'runtime-error
             :message (format nil "podCertificate keyType ~A is not supported" key-type))))
  (let* ((store (containerd-runtime-resource-store runtime))
         (material (let ((current (ensure-pod-certificate-key-material store pod source)))
                     (multiple-value-bind (chain pcr) (pod-certificate-issued store current)
                       (if chain (rotate-pod-certificate-key-material store pod source current pcr) current))))
         (name (getf material :name))
         (pcr (ignore-errors (get-core-resource store "podcertificaterequests" (pod-namespace pod) name)))
         (failure (and pcr (pod-certificate-request-failure pcr)))
         (chain (and pcr (gethash "certificateChain" (gethash "status" pcr (core-object))))))
    (when failure
      (error 'runtime-error :message (format nil "PodCertificateRequest ~A/~A ~A"
                                             (pod-namespace pod) name failure)))
    (unless (and (stringp chain) (plusp (length chain)))
      (error 'runtime-error
             :message (format nil "PodCertificateRequest ~A/~A is awaiting signer ~A"
                              (pod-namespace pod) name (gethash "signerName" source))))
    (let ((files nil) (key-pem (getf material :private-key-pem)))
      (flet ((add (path text) (when path (push (list path (trivial-utf-8:string-to-utf-8-bytes text)
                                                     default-mode) files))))
        (add (gethash "credentialBundlePath" source) (pod-certificate-credential-bundle key-pem chain))
        (add (gethash "keyPath" source) key-pem)
        (add (gethash "certificateChainPath" source) chain))
      (nreverse files))))

(defun node-pending-pod-certificate-claims (store)
  "The claim plists the node reports so the control plane creates each pod's
   PodCertificateRequest. Resending a claim for a request that already exists is
   idempotent, so every cached material is reported until its pod is pruned."
  (bt:with-lock-held ((pod-store-credential-lock store))
    (loop for material being the hash-values of (pod-store-pod-certificates store)
          collect (getf material :claim)
          ;; A rotation in progress asks for its next certificate too.
          when (getf material :next) collect (getf (getf material :next) :claim))))

(defun cluster-trust-bundle-matches-p (bundle signer selector)
  "True when BUNDLE has SIGNER and satisfies the label SELECTOR. As in the kubelet,
   an absent selector matches nothing and an empty one matches every bundle of the
   signer; matchExpressions apply as in any LabelSelector."
  (and (hash-table-p selector)
       (equal signer (gethash "signerName" (gethash "spec" bundle (core-object))))
       (workload-selector-matches-p selector (gethash "labels" (gethash "metadata" bundle)))))

(defun cluster-trust-bundle-volume-files (store source default-mode)
  "Resolve a clusterTrustBundle projected SOURCE against STORE's projected
   ClusterTrustBundles and return a single (path PEM-bytes mode) entry. Selects
   by name, or by signerName (optionally narrowed by labelSelector), with the
   matching bundles' PEMs concatenated in stable name order (KEP-4317)."
  (let* ((path (gethash "path" source))
         (name (gethash "name" source))
         (signer (gethash "signerName" source))
         (selector (gethash "labelSelector" source))
         (optional (eq t (gethash "optional" source)))
         (bundles
           (if name
               (let ((bundle (ignore-errors (get-core-resource store "clustertrustbundles" nil name))))
                 (cond (bundle (list bundle))
                       (optional nil)
                       ;; As for the kubelet, a mount that cannot be made yet keeps the
                       ;; Pod waiting and is retried; it is not an invalid Pod.
                       (t (error 'runtime-error
                                 :message (format nil "clusterTrustBundle ~A not found" name)))))
               (sort (remove-if-not (lambda (bundle)
                                      (cluster-trust-bundle-matches-p bundle signer selector))
                                    (list-core-resources store "clustertrustbundles"))
                     #'string< :key (lambda (bundle) (gethash "name" (gethash "metadata" bundle)))))))
    (when (and (not name) (null bundles) (not optional))
      (error 'runtime-error
             :message (format nil "combination of signerName ~A and labelSelector matched zero ClusterTrustBundles"
                              signer)))
    ;; As upstream's kubelet normalizes them: each certificate once, however many bundles hold it.
    (let* ((seen '())
           (pem (with-output-to-string (out)
                  (dolist (bundle bundles)
                    (let ((trust (gethash "trustBundle" (gethash "spec" bundle (core-object)))))
                      (when (and (stringp trust) (plusp (length trust)))
                        (loop for (label . der) in (handler-case (gr8s.security::csr-pem-blocks
                                                                  (trivial-utf-8:string-to-utf-8-bytes trust))
                                                     (error () nil))
                              when (and (equal label "CERTIFICATE") (not (member der seen :test #'equalp)))
                                do (push der seen)
                                   (let ((block (pure-tls/acme::wrap-pem "CERTIFICATE" (coerce der '(simple-array (unsigned-byte 8) (*))))))
                                     (write-string block out)
                                     (unless (uiop:string-suffix-p block (string #\Newline)) (terpri out))))))))))
      (list (list path (trivial-utf-8:string-to-utf-8-bytes pem) default-mode)))))

(defun pod-volume-desired-files (runtime pod volume)
  "Return VOLUME's (path bytes mode) entries and whether it is a projection at all."
  (let ((mode (lambda (source) (gethash "defaultMode" source #o644))))
    (cond
      ((gethash "configMap" volume)
       (let ((source (gethash "configMap" volume)))
         (values (object-volume-files runtime pod "configmaps" source (gethash "name" source)
                                      (funcall mode source)) t)))
      ((gethash "secret" volume)
       (let ((source (gethash "secret" volume)))
         (values (object-volume-files runtime pod "secrets" source (gethash "secretName" source)
                                      (funcall mode source)) t)))
      ((gethash "downwardAPI" volume)
       (let ((source (gethash "downwardAPI" volume)))
         (values (downward-volume-files pod (gethash "items" source #()) (funcall mode source)) t)))
      ((gethash "projected" volume)
       (let* ((projected (gethash "projected" volume)) (default-mode (funcall mode projected)))
         (values
          (loop for source across (gethash "sources" projected #())
                append (cond
                         ((gethash "configMap" source)
                          (let ((part (gethash "configMap" source)))
                            (object-volume-files runtime pod "configmaps" part (gethash "name" part) default-mode)))
                         ((gethash "secret" source)
                          (let ((part (gethash "secret" source)))
                            (object-volume-files runtime pod "secrets" part (gethash "name" part) default-mode)))
                         ((gethash "downwardAPI" source)
                          (downward-volume-files pod (gethash "items" (gethash "downwardAPI" source) #())
                                                 default-mode))
                         ((gethash "serviceAccountToken" source)
                          (projected-token-volume-files runtime pod (gethash "serviceAccountToken" source) default-mode))
                         ((gethash "clusterTrustBundle" source)
                          (cluster-trust-bundle-volume-files
                           (containerd-runtime-resource-store runtime)
                           (gethash "clusterTrustBundle" source) default-mode))
                         ((gethash "podCertificate" source)
                          (pod-certificate-volume-files
                           runtime pod (gethash "podCertificate" source) default-mode))))
          t)))
      (t (values nil nil)))))

(defun volume-file-pathname (directory relative)
  "Resolve a validated relative path beneath DIRECTORY without treating it as a wildcard."
  (unless (safe-volume-relative-path-p relative) (invalid-pod "unsafe volume projection path"))
  (merge-pathnames (uiop:parse-native-namestring relative) directory))

(defun volume-file-current-p (target bytes mode &optional owner)
  "Report whether TARGET already has exactly BYTES, permission MODE and, when given, OWNER."
  (and (probe-file target)
       (let ((stat (sb-posix:stat (uiop:native-namestring target))))
         (and (= mode (logand #o777 (sb-posix:stat-mode stat)))
              (or (null owner) (= owner (sb-posix:stat-uid stat)))))
       (equalp bytes (read-file-octets target))))

(defun volume-directory-files (directory)
  "List every file beneath DIRECTORY without following links."
  (append (uiop:directory-files directory)
          (loop for child in (uiop:subdirectories directory)
                append (volume-directory-files child))))

(defun publish-pod-volume-files (directory files group)
  "Make DIRECTORY hold exactly FILES, (path bytes mode [owner]) entries, with GROUP readable when an
fsGroup applies and a file given an OWNER owned by that user."
  (let ((wanted nil))
    (loop for (relative bytes mode owner) in files
          do (let ((target (volume-file-pathname directory relative))
                   (actual (if group (logior mode #o440) mode)))
               (push (uiop:native-namestring target) wanted)
               (unless (volume-file-current-p target bytes actual owner)
                 (write-projected-volume-file target bytes actual group owner))))
    (dolist (path (volume-directory-files directory))
      (unless (member (uiop:native-namestring path) wanted :test #'equal)
        (delete-file path)))))

(defun refresh-pod-projected-volumes (runtime pod)
  "Bring POD's existing projected volumes up to date, keeping old content on any failure."
  (loop for volume across (gethash "volumes" (gethash "spec" (pod-to-object pod)) #())
        for directory = (pod-volume-directory runtime pod (gethash "name" volume))
        when (uiop:directory-exists-p directory)
          do (handler-case
                 (multiple-value-bind (files projection) (pod-volume-desired-files runtime pod volume)
                   (when projection
                     (publish-pod-volume-files directory files (pod-fs-group pod))))
               ((or runtime-error kubernetes-error file-error sb-posix:syscall-error) (condition)
                 (format *error-output* "gr8s Pod ~A/~A volume ~A refresh: ~A~%" (pod-namespace pod)
                         (pod-name pod) (gethash "name" volume) condition)))))
