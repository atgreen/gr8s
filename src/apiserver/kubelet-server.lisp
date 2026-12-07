;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Serve a node's kubelet endpoints over HTTPS, as the kubelet does on port 10250:
;;;; /metrics/resource, /metrics/cadvisor, /stats/summary, /metrics, /metrics/probes, /metrics/slis and
;;;; /healthz, for
;;;; metrics-server, Prometheus and the API
;;;; server's Node proxy. The serving certificate is signed by the cluster CA for the
;;;; node's address, so clients that trust the in-cluster CA verify it. Requests are
;;;; authenticated by a client certificate from that CA or by a bearer token checked
;;;; with a TokenReview, and authorized with a SubjectAccessReview on the nodes
;;;; subresource the path maps to, both delegated to the API server and cached for
;;;; the kubelet's default lifetimes. The API server's Node proxy reaches this
;;;; listener with its own client certificate.

(in-package #:gr8s.apiserver)

(defparameter +kubelet-default-port+ 10250
  "The kubelet's authenticated HTTPS port, which clients assume when a Node reports none.")

(defparameter +kubelet-apiserver-client-name+ "kube-apiserver-kubelet-client"
  "The API server's identity toward kubelets.")

;;; Credentials, issued by the cluster CA

(defun encode-kubelet-subject (common-name &optional organization)
  "Encode an X.501 Name holding ORGANIZATION, when given, and COMMON-NAME."
  (apply #'pure-tls/acme::encode-sequence
         (append
          (when organization
            (list (pure-tls/acme::encode-set
                   (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid '(2 5 4 10))
                                                   (pure-tls/acme::encode-utf8-string organization)))))
          (list (pure-tls/acme::encode-set
                 (pure-tls/acme::encode-sequence (pure-tls/acme::encode-oid pure-tls/acme::*oid-common-name*)
                                                 (pure-tls/acme::encode-utf8-string common-name)))))))

(defun ipv4-address-octets (address)
  "Return dotted-quad ADDRESS as four octets, or NIL when it is not one."
  (let ((parts (uiop:split-string address :separator ".")))
    (when (and (= 4 (length parts))
               (every (lambda (part) (and (plusp (length part)) (every #'digit-char-p part) (<= (parse-integer part) 255)))
                      parts))
      (coerce (mapcar #'parse-integer parts) '(vector (unsigned-byte 8))))))

(defun kubelet-san-extension (addresses dns-names)
  "Encode subjectAltName with DNS-NAMES and the IPv4 ADDRESSES."
  (apply #'pure-tls/acme::encode-sequence
         (append (loop for name in dns-names collect (pure-tls/acme::encode-der #x82 (pki-ascii-octets name)))
                 (loop for address in addresses
                       for octets = (ipv4-address-octets address)
                       when octets collect (pure-tls/acme::encode-der #x87 octets)))))

(defun leaf-rotation-manifest-path (certificate-path)
  (make-pathname :name (format nil ".~A-rotation" (pathname-name certificate-path))
                 :type "json" :defaults certificate-path))

(defun finish-pending-leaf-rotation (certificate-path key-path)
  "Complete a durable key/certificate replacement interrupted after its intent was recorded."
  (let ((manifest-path (leaf-rotation-manifest-path certificate-path)))
    (when (probe-file manifest-path)
      (let ((record (com.inuoe.jzon:parse manifest-path)))
        (unless (and (hash-table-p record)
                     (equal "gr8s-leaf-rotation" (gethash "format" record))
                     (eql 1 (gethash "version" record))
                     (stringp (gethash "key" record))
                     (stringp (gethash "certificate" record)))
          (pki-fail "invalid-leaf-rotation" "Invalid leaf rotation manifest ~A" manifest-path))
        (write-private-text-atomically key-path (gethash "key" record))
        (write-private-text-atomically certificate-path (gethash "certificate" record))
        (delete-file manifest-path)))))

(defun replace-leaf-key-pair (certificate-path key-path certificate-pem key-pem)
  "Durably replace a complete leaf identity, recoverable by FINISH-PENDING-LEAF-ROTATION."
  (let ((manifest-path (leaf-rotation-manifest-path certificate-path)))
    (write-private-text-atomically
     manifest-path
     (com.inuoe.jzon:stringify
      (gr8s.resources::core-object "format" "gr8s-leaf-rotation" "version" 1
                                   "key" key-pem "certificate" certificate-pem)))
    (write-private-text-atomically key-path key-pem)
    (write-private-text-atomically certificate-path certificate-pem)
    (delete-file manifest-path)))

(defun kubelet-certificate-pem (pki public-key common-name organization &key server addresses dns-names)
  "Sign PUBLIC-KEY, a SubjectPublicKeyInfo, as COMMON-NAME in ORGANIZATION: a client certificate,
or with SERVER a serving one for ADDRESSES and DNS-NAMES. Return its PEM followed by the CA's."
  (let ((der (certificate-der
              (pure-tls/acme::encode-subject +pki-ca-common-name+)
              (encode-kubelet-subject common-name organization)
              public-key
              (append
               (list (pure-tls/acme::encode-critical-extension
                      +oid-key-usage+ (pure-tls/acme::encode-bit-string #(#x80) 7))
                     (pure-tls/acme::encode-extension
                      +oid-extended-key-usage+
                      (pure-tls/acme::encode-sequence
                       (pure-tls/acme::encode-oid (if server '(1 3 6 1 5 5 7 3 1) +oid-client-auth+)))))
               (when server
                 (list (pure-tls/acme::encode-extension pure-tls/acme::*oid-subject-alt-name*
                                                        (kubelet-san-extension addresses dns-names)))))
              (cluster-pki-ca-private-key pki) :issuer-certificate (cluster-pki-ca-certificate pki))))
    (concatenate 'string (pure-tls/acme::wrap-pem "CERTIFICATE" der)
                 (pure-tls/acme::wrap-pem
                  "CERTIFICATE" (pure-tls::x509-certificate-raw-der (cluster-pki-ca-certificate pki))))))

(defun issue-cluster-certificate (pki certificate-path key-path common-name organization
                                  &key server (addresses nil) (dns-names nil) rotate-key)
  "Issue COMMON-NAME while preserving an existing key, so renewal replaces one file.
An initial interrupted key-first creation is retryable; a certificate without its key is refused."
  (finish-pending-leaf-rotation certificate-path key-path)
  (when (and (probe-file certificate-path) (not (probe-file key-path)))
    (pki-fail "incomplete-leaf-identity" "Certificate ~A exists without its private key" certificate-path))
  (let ((new-key-p (or rotate-key (not (probe-file key-path))))
        (old-key-pem (when (probe-file key-path) (uiop:read-file-string key-path))))
    (multiple-value-bind (private public)
        (if new-key-p
            (ironclad:generate-key-pair :secp256r1)
            (let* ((private (pure-tls:load-private-key key-path))
                   (parameters (ironclad:destructure-private-key private))
                   (encoded-public (getf parameters :y)))
              (unless (and (getf parameters :x) encoded-public)
                (pki-fail "invalid-leaf-key" "Private key ~A must be a P-256 EC key" key-path))
              (values private (ironclad:make-public-key :secp256r1 :y encoded-public))))
    (let* ((key-pem (and new-key-p (pure-tls/acme::encode-ec-private-key-pem private)))
           (certificate-pem
             (kubelet-certificate-pem pki (pure-tls/acme::encode-ec-public-key public)
                                      common-name organization
                                      :server server :addresses addresses :dns-names dns-names)))
      (ensure-directories-exist certificate-path)
      (handler-case
          (if (and rotate-key old-key-pem (probe-file certificate-path))
              (replace-leaf-key-pair certificate-path key-path certificate-pem key-pem)
              (progn
                (when new-key-p (write-private-text-atomically key-path key-pem))
                (write-private-text-atomically certificate-path certificate-pem)))
        (error (condition)
          (when (and rotate-key old-key-pem)
            (write-private-text-atomically key-path old-key-pem)
            (ignore-errors (delete-file (leaf-rotation-manifest-path certificate-path))))
          (error condition)))
      (values certificate-path key-path)))))

(defun kubelet-credential-paths (directory)
  "Return the serving certificate, its key, the client certificate and its key under DIRECTORY."
  (let ((directory (uiop:ensure-directory-pathname directory)))
    (values (merge-pathnames "kubelet.crt" directory) (merge-pathnames "kubelet.key" directory)
            (merge-pathnames "kubelet-client.crt" directory) (merge-pathnames "kubelet-client.key" directory))))

(defun issue-kubelet-credentials (pki directory node-name addresses)
  "Give NODE-NAME's kubelet a serving certificate for ADDRESSES and its node name, and a client
certificate as system:node:NODE-NAME for the reviews it delegates, as kubelet TLS bootstrap would.
Both are issued afresh, so an address that changed is covered."
  (multiple-value-bind (certificate key client-certificate client-key) (kubelet-credential-paths directory)
    (let ((subject (format nil "system:node:~A" node-name)))
      (issue-cluster-certificate pki certificate key subject "system:nodes"
                                 :server t :addresses addresses
                                 :dns-names (remove-duplicates (list node-name (machine-instance)) :test #'equal))
      (issue-cluster-certificate pki client-certificate client-key subject "system:nodes"))))

(defun ensure-apiserver-kubelet-client-credentials
    (pki &key (renew-within +certificate-leaf-renewal-seconds+) rotate-key)
  "Return the API server's client certificate and key toward kubelets, issuing them when missing."
  (let ((certificate (merge-pathnames "apiserver-kubelet-client.crt" (cluster-pki-root pki)))
        (key (merge-pathnames "apiserver-kubelet-client.key" (cluster-pki-root pki))))
    (bt:with-lock-held ((cluster-pki-lock pki))
      (finish-pending-leaf-rotation certificate key)
      (unless (and (probe-file certificate) (probe-file key)
                   (not (certificate-renewal-due-p certificate renew-within))
                   (handler-case
                       (progn
                         (pure-tls::verify-certificate-chain
                          (list (first (pure-tls:load-certificate-chain certificate)))
                          (list (cluster-pki-ca-certificate pki))
                          :purpose :client-auth :trust-anchor-mode :replace)
                         t)
                     (error () nil)))
        (issue-cluster-certificate pki certificate key +kubelet-apiserver-client-name+ "system:masters"
                                   :rotate-key rotate-key)))
    (values certificate key)))

;;; HTTPS requests with client credentials

(defun tls-http-request (&key address port server-name (method :get) target headers body
                              trust-certificates client-certificate client-key dial (timeout 10))
  "Send one HTTP/1.1 request over TLS verified against TRUST-CERTIFICATES for SERVER-NAME,
presenting CLIENT-CERTIFICATE when given. Return the status, lowercase headers and body octets."
  ;; The transport lives in the shared client; keep this entry point's contract,
  ;; including the "no answer" wording a deadline reports to callers.
  (handler-case
      (gr8s.http-client:https-request
       :host address :port port :server-name server-name :method method :target target
       :headers headers :body body :trust-certificates trust-certificates
       :client-certificate client-certificate :client-key client-key :dial dial :timeout timeout)
    ((or cl-cancel:deadline-exceeded sb-sys:deadline-timeout) ()
      (error "no answer from ~A:~D within ~D seconds" address port timeout))))

;;; Delegated authentication and authorization

(defstruct (kubelet-auth (:constructor %make-kubelet-auth))
  "How a kubelet checks its callers: certificates against CLIENT-CA, and tokens and access with
the API server at API-ADDRESS:API-PORT, which it trusts by TRUST-CERTIFICATES and reaches as
CLIENT-CERTIFICATE. REVIEW, when set, replaces the API call: it takes a review object and
returns the API server's answer."
  client-ca
  api-address
  (api-port 443)
  (api-server-name "kubernetes.default.svc")
  trust-certificates
  client-certificate
  client-key
  review
  (cache (make-hash-table :test #'equal))
  (lock (bt:make-lock "gr8s kubelet auth cache")))

(defparameter +kubelet-authentication-cache-seconds+ 120
  "How long a token's review is reused, the kubelet's default.")

(defparameter +kubelet-authorized-cache-seconds+ 300
  "How long an allowed access review is reused, the kubelet's default.")

(defparameter +kubelet-unauthorized-cache-seconds+ 30
  "How long a denied access review is reused, the kubelet's default.")

(defparameter +kubelet-auth-cache-limit+ 1024
  "Entries kept before the cache starts over, so reviews of many tokens cost bounded memory.")

(defun make-kubelet-auth (&key client-ca api-address (api-port 443) trust-certificates
                               client-certificate client-key review)
  "Return how a kubelet authenticates and authorizes its callers."
  (%make-kubelet-auth :client-ca client-ca :api-address api-address :api-port api-port
                      :trust-certificates trust-certificates :client-certificate client-certificate
                      :client-key client-key :review review))

(defun kubelet-auth-cached (auth key ttl-function compute)
  "Return KEY's cached answer, or COMPUTE it and keep it for as long as TTL-FUNCTION says it may be."
  (let ((now (get-universal-time)))
    (bt:with-lock-held ((kubelet-auth-lock auth))
      (let ((entry (gethash key (kubelet-auth-cache auth))))
        (when (and entry (< now (car entry)))
          (return-from kubelet-auth-cached (cdr entry)))))
    (let ((value (funcall compute)))
      (bt:with-lock-held ((kubelet-auth-lock auth))
        (when (>= (hash-table-count (kubelet-auth-cache auth)) +kubelet-auth-cache-limit+)
          (clrhash (kubelet-auth-cache auth)))
        (setf (gethash key (kubelet-auth-cache auth)) (cons (+ now (funcall ttl-function value)) value)))
      value)))

(defun kubelet-review-redirect-endpoint (location default-port)
  "Parse a Raft-leader redirect LOCATION into (values host port target). The path and
   query are preserved; a Location without a port falls back to DEFAULT-PORT."
  (let ((uri (puri:parse-uri location)))
    (values (puri:uri-host uri)
            (or (puri:uri-port uri) default-port)
            (format nil "~A~@[?~A~]" (or (puri:uri-path uri) "/") (puri:uri-query uri)))))

(defun kubelet-delegated-review (auth review)
  "Create REVIEW, a TokenReview or SubjectAccessReview object, with the API server and
return its answer. A SubjectAccessReview is a write, so in HA a follower API server
replies 307 to the Raft leader (podster-v7c follow-up); follow that redirect once so the
kubelet can actually authorize its callers."
  (if (kubelet-auth-review auth)
      (funcall (kubelet-auth-review auth) review)
      (let* ((group (if (equal "TokenReview" (gethash "kind" review)) "authentication.k8s.io" "authorization.k8s.io"))
             (resource (if (equal "TokenReview" (gethash "kind" review)) "tokenreviews" "subjectaccessreviews"))
             (target (format nil "/apis/~A/v1/~A" group resource))
             (body (gr8s.resources:stringify-to-utf-8-bytes review)))
        (flet ((post (address port path)
                 (tls-http-request :address address :port port
                                   :server-name (kubelet-auth-api-server-name auth) :method :post
                                   :target path
                                   :headers '(("Content-Type" . "application/json") ("Accept" . "application/json"))
                                   :body body
                                   :trust-certificates (kubelet-auth-trust-certificates auth)
                                   :client-certificate (kubelet-auth-client-certificate auth)
                                   :client-key (kubelet-auth-client-key auth))))
          (multiple-value-bind (code headers rbody)
              (post (kubelet-auth-api-address auth) (kubelet-auth-api-port auth) target)
            (when (member code '(307 308))
              (let ((location (cdr (assoc "location" headers :test #'string-equal))))
                (when location
                  (multiple-value-bind (host port path)
                      (kubelet-review-redirect-endpoint location (kubelet-auth-api-port auth))
                    (when host
                      (multiple-value-setq (code headers rbody) (post host port (or path target))))))))
            (unless (<= 200 code 299)
              (error "~A review failed with HTTP ~D: ~A" (gethash "kind" review) code
                     (trivial-utf-8:utf-8-bytes-to-string rbody)))
            (com.inuoe.jzon:parse rbody))))))

(defun kubelet-token-identity (auth token)
  "Return the identity a TokenReview finds for TOKEN, or NIL when the token is not valid."
  (kubelet-auth-cached
   auth (list :token (octets-to-hex (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes token))))
   (constantly +kubelet-authentication-cache-seconds+)
   (lambda ()
     (let* ((answer (kubelet-delegated-review
                     auth (core-object "apiVersion" "authentication.k8s.io/v1" "kind" "TokenReview"
                                       "spec" (core-object "token" token))))
            (status (gethash "status" answer)))
       (when (and (hash-table-p status) (eq t (gethash "authenticated" status)))
         (let ((user (gethash "user" status)))
           (make-api-user-identity :username (gethash "username" user)
                                   :uid (let ((uid (gethash "uid" user))) (and (plusp (length uid)) uid))
                                   :groups (coerce (gethash "groups" user #()) 'vector)
                                   :extra (let ((extra (gethash "extra" user))) (and (hash-table-p extra) extra)))))))))

(defun kubelet-authenticate (auth chain authorization)
  "Return the caller's identity from a verified client certificate CHAIN or the bearer token in
the AUTHORIZATION header, or NIL."
  (or (and chain (handler-case (certificate-api-identity chain (kubelet-auth-client-ca auth))
                   (kubernetes-error () nil)))
      (let ((token (authorization-bearer-token authorization)))
        (and token (kubelet-token-identity auth token)))))

(defun kubelet-authorized-p (auth identity verb subresource node-name)
  "Ask whether IDENTITY may VERB nodes/SUBRESOURCE on NODE-NAME."
  (let ((actor (api-identity-actor identity)))
    (kubelet-auth-cached
     auth (list :access (gethash "username" actor) (coerce (gethash "groups" actor #()) 'list)
                (gethash "uid" actor) verb subresource node-name)
     (lambda (allowed) (if allowed +kubelet-authorized-cache-seconds+ +kubelet-unauthorized-cache-seconds+))
     (lambda ()
       (let* ((spec (core-object "user" (gethash "username" actor) "groups" (gethash "groups" actor #())
                                 "resourceAttributes" (core-object "verb" verb "version" "v1" "resource" "nodes"
                                                                   "subresource" subresource "name" node-name)))
              (answer (progn
                        (when (gethash "uid" actor) (setf (gethash "uid" spec) (gethash "uid" actor)))
                        (when (hash-table-p (gethash "extra" actor)) (setf (gethash "extra" spec) (gethash "extra" actor)))
                        (kubelet-delegated-review
                         auth (core-object "apiVersion" "authorization.k8s.io/v1" "kind" "SubjectAccessReview"
                                           "spec" spec))))
              (status (gethash "status" answer)))
         (and (hash-table-p status) (eq t (gethash "allowed" status))))))))

(defun kubelet-request-verb (method)
  "Map an HTTP METHOD to the verb the kubelet authorizes, as its auth filter does."
  (case method (:post "create") (:get "get") (:put "update") (:patch "patch") (:delete "delete") (t "")))

(defun kubelet-request-subresources (path)
  "Return the nodes subresources that may allow PATH, in the order the kubelet tries them.
With fine-grained authorization, always on since 1.36, /pods, /healthz and /configz have their
own subresource and fall back to proxy; /stats and /metrics have only theirs."
  (flet ((under (prefix) (or (equal path prefix) (uiop:string-prefix-p (concatenate 'string prefix "/") path))))
    (append
     (cond ((or (under "/allocatedPods") (under "/pods") (under "/runningpods")) '("pods"))
           ((under "/healthz") '("healthz"))
           ((under "/configz") '("configz")))
     (list (cond ((under "/stats") "stats")
                 ((under "/metrics") "metrics")
                 ((under "/logs") "log")
                 ((under "/checkpoint") "checkpoint")
                 ((under "/statusz") "statusz")
                 ((under "/flagz") "configz")
                 (t "proxy"))))))

;;; The listener

(defclass kubelet-acceptor (gr8s-acceptor)
  ((certificate :initarg :certificate :reader kubelet-acceptor-certificate)
   (private-key :initarg :private-key :reader kubelet-acceptor-private-key)
   (node-name :initarg :node-name :reader kubelet-acceptor-node-name)
   (auth :initarg :auth :reader kubelet-acceptor-auth)
   (stats-function :initarg :stats-function :reader kubelet-acceptor-stats-function)
   (cadvisor-function :initarg :cadvisor-function :initform (constantly nil) :reader kubelet-acceptor-cadvisor-function)
   (probes-function :initarg :probes-function :initform (constantly nil) :reader kubelet-acceptor-probes-function)
   (states-function :initarg :states-function :initform (lambda () (values 0 nil)) :reader kubelet-acceptor-states-function)
   (network-metrics-function :initarg :network-metrics-function :initform (constantly "")
                             :reader kubelet-acceptor-network-metrics-function)
   (volumes-function :initarg :volumes-function :initform (constantly nil) :reader kubelet-acceptor-volumes-function)
   ;; KEP-2862: /pods, /runningpods and /configz, which fine-grained authorization guards.
   (pods-function :initarg :pods-function :initform (constantly nil) :reader kubelet-acceptor-pods-function)
   (running-pods-function :initarg :running-pods-function :initform (constantly nil)
                          :reader kubelet-acceptor-running-pods-function)
   (config :initarg :config :initform nil :reader kubelet-acceptor-config)
   ;; KEP-3466: each health check's last result and how often it has passed or failed.
   (health-checks :initform (make-hash-table :test #'equal) :reader kubelet-acceptor-health-checks)
   (health-checks-lock :initform (bt:make-lock "kubelet health checks") :reader kubelet-acceptor-health-checks-lock))
  (:documentation "Serve a node's kubelet endpoints to authenticated, authorized callers over TLS.")
  (:default-initargs
   :taskmaster (make-instance 'hunchentoot:one-thread-per-connection-taskmaster :max-thread-count 64
                                                                                  :max-accept-count 128)))

(defmethod hunchentoot:acceptor-ssl-p ((acceptor kubelet-acceptor))
  "Identify this acceptor as HTTPS."
  t)

(defmethod hunchentoot:process-connection :around ((acceptor kubelet-acceptor) socket)
  "Keep each connection's verified client chain to that connection."
  (let ((*api-connection-certificate-chain* nil)) (call-next-method)))

(defmethod hunchentoot:initialize-connection-stream ((acceptor kubelet-acceptor) stream)
  "Accept an optional client certificate, whose chain the request's authentication then verifies."
  (with-tls-handshake-deadline (*tls-handshake-seconds*)
    (let* ((pure-tls:*server-ticket-key* (ironclad:random-data 32))
           (tls (pure-tls:make-tls-server-stream stream :certificate (kubelet-acceptor-certificate acceptor)
                                                        :key (kubelet-acceptor-private-key acceptor)
                                                        :verify pure-tls:+verify-peer+ :trust-store nil)))
      (setf *api-connection-certificate-chain* (pure-tls:tls-peer-certificate-chain tls))
      tls)))

(defun kubelet-text-response (code text &optional (content-type "text/plain; charset=utf-8"))
  "Answer with status CODE and TEXT."
  (setf (hunchentoot:return-code*) code (hunchentoot:content-type*) content-type)
  text)

(defun kubelet-own-metrics-text (states node-name &optional volumes network-metrics)
  "Render the kubelet's own /metrics: STATES, the running Pod count and container states, the
instrumented runtime operations and Pod latencies, its identity, the statistics of VOLUMES,
the (namespace claim host-path) of each mounted claim, and the process collector."
  (with-output-to-string (out)
    (write-string (kubelet-instrumentation-text) out)
    (write-string (dns-metrics-text) out)
    (write-prometheus-family out "kubelet_node_name" "[ALPHA] The node's name. The count is always 1." "gauge"
                             (list (list (list (cons "node" node-name)) 1)))
    (when states
      (write-prometheus-family out "kubelet_running_containers" "[ALPHA] Number of containers currently running" "gauge"
                               (loop for (state . count) in (second states)
                                     collect (list (list (cons "container_state" state)) count)))
      (write-prometheus-family out "kubelet_running_pods" "[ALPHA] Number of pods that have a running pod sandbox" "gauge"
                               (list (list nil (first states)))))
    (write-string (kubelet-volume-stats-text volumes) out)
    (write-string (gr8s.kubelet::podresources-metrics-text) out)
    (when network-metrics (write-string network-metrics out))
    (write-string (process-metrics-text) out)))

(defvar *kubelet-process-start-time* (get-universal-time)
  "When this process started serving, in universal time.")

(defun kubelet-probe-metrics-text (manager)
  "Render the kubelet's /metrics/probes from the probe workers of MANAGER, which may be NIL.
As upstream's workers do, each result series appears once that result has happened, and
goes with its worker."
  (let ((totals nil) (durations nil))
    (when manager
      (bt:with-lock-held ((container-probe-manager-lock manager))
        (loop for target being the hash-values of (container-probe-manager-targets manager)
              do (dolist (worker (container-probe-target-workers target))
                   (let ((labels (list (cons "container" (container-probe-target-name target))
                                       (cons "namespace" (or (container-probe-target-namespace target) ""))
                                       (cons "pod" (or (container-probe-target-pod-name target) ""))))
                         (type (container-probe-worker-type worker)))
                     (loop for (result count) in (list (list "successful" (container-probe-worker-successes worker))
                                                       (list "failed" (container-probe-worker-failures worker)))
                           when (plusp count)
                             do (push (list (append labels (list (cons "pod_uid" (container-probe-target-uid target))
                                                                 (cons "probe_type" type) (cons "result" result)))
                                            count)
                                      totals))
                     (let ((histogram (container-probe-worker-latencies worker)))
                       (when histogram
                         (push (cons (append labels (list (cons "probe_type" type))) (copy-histogram histogram))
                               durations))))))))
    (with-output-to-string (out)
      (write-prometheus-histograms out "prober_probe_duration_seconds" "[ALPHA] Duration in seconds for a probe response."
                                   durations)
      (write-prometheus-family out "prober_probe_total"
                               "[BETA] Cumulative number of a liveness, readiness or startup probe for a container by result."
                               "counter" totals)
      (write-prometheus-family out "process_start_time_seconds" "[ALPHA] Start time of the process since unix epoch in seconds." "gauge"
                               (list (list nil (- *kubelet-process-start-time* 2208988800)))))))

(defparameter *kubelet-log-directory* #p"/var/log/"
  "The directory the kubelet's /logs/ endpoint serves, as upstream's http.FileServer over /var/log.")

(defun kubelet-log-pathname (path)
  "Map a /logs/... request PATH to a pathname under *kubelet-log-directory*, or NIL when a
segment is empty-named, . or .., which could leave the directory."
  (let ((segments (uiop:split-string (subseq path (min (length path) (length "/logs/"))) :separator "/")))
    (unless (some (lambda (segment) (member segment '("." "..") :test #'equal)) segments)
      (let ((names (remove "" segments :test #'equal)))
        (if (or (null names) (uiop:string-suffix-p path "/"))
            (merge-pathnames (format nil "~{~A/~}" names) *kubelet-log-directory*)
            (merge-pathnames (format nil "~{~A/~}~A" (butlast names) (car (last names))) *kubelet-log-directory*))))))

(defun kubelet-html-escape (text)
  "Escape TEXT for an HTML listing, as Go's htmlReplacer does."
  (with-output-to-string (out)
    (loop for character across text
          do (case character
               (#\& (write-string "&amp;" out)) (#\< (write-string "&lt;" out)) (#\> (write-string "&gt;" out))
               (#\" (write-string "&#34;" out)) (#\' (write-string "&#39;" out))
               (t (write-char character out))))))

;;; Node log query (KEP-2258): /logs/?query=... when enableSystemLogQuery is on.

(defvar *kubelet-enable-system-log-query* nil
  "True when the kubelet answers /logs/?query=..., as upstream's enableSystemLogQuery, off by default.")

(defparameter *kubelet-journalctl* "journalctl"
  "The journalctl a node log query runs for services that log to the journal.")

(defparameter *kubelet-log-query-seconds* 30
  "How long a node log query may run before its output is cut off, as upstream's 30 seconds.")

(defun log-query-field-error (field kind value detail)
  "FIELD's error as apimachinery's field.Error prints it."
  (format nil "~A: ~A~@[: ~A~]~@[: ~A~]" field kind
          (cond ((eq value :none) nil)
                ((stringp value) (com.inuoe.jzon:stringify value))
                ((listp value) (com.inuoe.jzon:stringify (coerce value 'vector)))
                (t (princ-to-string value)))
          detail))

(defun log-query-errors-text (errors)
  "ERRORS as an aggregate error prints them: one alone, several in brackets."
  (if (rest errors) (format nil "[~{~A~^, ~}]" errors) (first errors)))

(defstruct node-log-query
  files services since until tail-lines pattern boot)

(defun log-query-options-p (query)
  "True when QUERY sets any option besides the files and services it names."
  (or (node-log-query-since query) (node-log-query-until query) (node-log-query-tail-lines query)
      (node-log-query-pattern query) (node-log-query-boot query)))

(defun parse-log-query-integer (text)
  "TEXT as Go's strconv.Atoi reads it, or NIL."
  (and (plusp (length text))
       (let ((start (if (find (char text 0) "+-") 1 0)))
         (and (< start (length text)) (every #'digit-char-p (subseq text start))))
       (parse-integer text)))

(defun parse-node-log-query (parameters)
  "Read the node log query PARAMETERS, an alist of query parameters, name, as upstream's
newNodeLogQuery does, returning (values query errors). QUERY is NIL when no parameter it
knows is set, so the request is the log file server's."
  (let ((query (make-node-log-query)) (errors '()) (any nil))
    (flet ((value (name) (cdr (assoc name parameters :test #'string=)))
           (invalid (field value detail) (push (log-query-field-error field "Invalid value" value detail) errors)))
      (let ((queries (loop for (name . value) in parameters when (string= name "query") collect value)))
        ;; A / or \ names a file under the log directory; anything else is a service.
        (dolist (entry queries)
          (cond ((find-if (lambda (c) (find c "/\\")) entry) (push entry (node-log-query-files query)))
                ((plusp (length (string-trim '(#\Space #\Tab #\Newline #\Return) entry)))
                 (push entry (node-log-query-services query)))))
        (setf (node-log-query-files query) (nreverse (node-log-query-files query))
              (node-log-query-services query) (nreverse (node-log-query-services query)))
        (when queries
          (setf any t)
          (unless (or (node-log-query-files query) (node-log-query-services query))
            (invalid "query" queries "query cannot be empty"))))
      (let ((since (value "sinceTime")))
        (when (plusp (length since))
          (setf any t)
          (let ((nanos (cl-cel::cel-parse-rfc3339 since)))
            (if nanos (setf (node-log-query-since query) nanos) (invalid "sinceTime" since "invalid time format")))))
      (let ((until (value "untilTime")))
        (when (plusp (length until))
          (setf any t)
          (let ((nanos (cl-cel::cel-parse-rfc3339 until)))
            (if nanos (setf (node-log-query-until query) nanos) (invalid "untilTime" until "invalid time format")))))
      (let ((tail (value "tailLines")))
        (when (plusp (length tail))
          (setf any t)
          (let ((lines (parse-log-query-integer tail)))
            (if lines (setf (node-log-query-tail-lines query) lines) (invalid "tailLines" tail "must be an integer")))))
      (let ((pattern (value "pattern")))
        (when (plusp (length pattern))
          (setf any t (node-log-query-pattern query) pattern)))
      (let ((boot (value "boot")))
        (when (plusp (length boot))
          (setf any t)
          (let ((number (parse-log-query-integer boot)))
            (if number (setf (node-log-query-boot query) number) (invalid "boot" boot "must be an integer"))))))
    (cond (errors (values nil (nreverse errors)))
          (any (values query nil))
          (t (values nil nil)))))

(defun log-query-secure-join (name)
  "NAME joined under *kubelet-log-directory* as securejoin does: .. stops at the directory, so
the result never leaves it. Returns a pathname, which may not exist."
  (let ((names '()))
    (dolist (segment (uiop:split-string name :separator "/"))
      (cond ((member segment '("" ".") :test #'string=))
            ((string= segment "..") (pop names))
            (t (push segment names))))
    (setf names (nreverse names))
    (if names
        (merge-pathnames (format nil "~{~A/~}~A" (butlast names) (car (last names))) *kubelet-log-directory*)
        *kubelet-log-directory*)))

(defun log-query-within-directory-p (pathname)
  "True when PATHNAME, with its links resolved, lies under the log directory."
  (let ((true (ignore-errors (truename pathname)))
        (root (ignore-errors (truename *kubelet-log-directory*))))
    (and true root (uiop:subpathp true root))))

(defun validate-node-log-query (query)
  "QUERY's errors, as upstream's nodeLogQuery validate reports them."
  (let ((errors '()) (files (node-log-query-files query)) (services (node-log-query-services query)))
    (flet ((invalid (field value detail) (push (log-query-field-error field "Invalid value" value detail) errors)))
      (dolist (service services)
        (cond ((> (length service) 256) (invalid "query" service "length must be less than 256"))
              ((cl-ppcre:scan "[^a-zA-Z\\-_.:0-9@]" service) (invalid "query" service "input contains unsafe characters"))))
      (cond
        ((and (null files) (null services))
         (push (log-query-field-error "query" "Required value" :none "cannot be empty with options") errors))
        ((and files services)
         (invalid "query" (format nil "[~{~A~^ ~}], [~{~A~^ ~}]" files services) "cannot specify a file and service"))
        ((rest files) (invalid "query" files "cannot specify more than one file"))
        ((and files (log-query-options-p query)) (invalid "query" files "cannot specify file with options"))
        (files
         (let ((pathname (log-query-secure-join (first files))))
           (unless (and (or (probe-file pathname) (uiop:directory-exists-p pathname))
                        (log-query-within-directory-p pathname))
             (invalid "query" files (format nil "stat ~A: no such file or directory" (namestring pathname)))))))
      (let ((since (node-log-query-since query)) (until (node-log-query-until query)))
        (when (and since until (> since until))
          (invalid "untilTime" (cl-cel::cel-format-timestamp until) "must be after `sinceTime`")))
      (let ((lines (node-log-query-tail-lines query)))
        (when (and lines (minusp lines)) (invalid "tailLines" lines "cannot be less than 0")))
      (let ((boot (node-log-query-boot query)))
        (when (and boot (plusp boot)) (invalid "boot" boot "must be less than 1")))
      (let ((pattern (node-log-query-pattern query)))
        (when (and pattern (not (ignore-errors (cl-ppcre:create-scanner pattern) t)))
          (invalid "pattern" pattern "invalid regex"))))
    (nreverse errors)))

(defun journal-time-text (nanos)
  "NANOS since the epoch as journalctl reads a UTC time."
  (let ((text (cl-cel::cel-format-timestamp nanos)))
    (format nil "~A ~A UTC" (subseq text 0 10) (string-right-trim "Z" (subseq text 11)))))

(defun journalctl-arguments (query services)
  "journalctl's arguments for QUERY's SERVICES, as upstream's getLoggingCmd builds them."
  (append (list "--utc" "--no-pager" "--output=short-precise")
          (when (node-log-query-since query)
            (list (format nil "--since=~A" (journal-time-text (node-log-query-since query)))))
          (when (node-log-query-until query)
            (list (format nil "--until=~A" (journal-time-text (node-log-query-until query)))))
          (when (node-log-query-tail-lines query)
            (list "--pager-end" (format nil "--lines=~D" (node-log-query-tail-lines query))))
          (mapcar (lambda (service) (format nil "--unit=~A" service)) services)
          (when (node-log-query-pattern query)
            (list (format nil "--grep=~A" (node-log-query-pattern query))))
          (when (node-log-query-boot query)
            (list "--boot" (format nil "~D" (node-log-query-boot query))))))

(defun run-log-command (arguments)
  "Run *kubelet-journalctl* with ARGUMENTS for at most *kubelet-log-query-seconds*,
returning what it printed, or NIL when it could not run."
  (let ((process (ignore-errors
                  (sb-ext:run-program *kubelet-journalctl* arguments :search t :wait nil
                                                                     :input nil :output :stream :error nil))))
    (when process
      (let ((output (make-string-output-stream)))
        (handler-case
            (sb-ext:with-timeout *kubelet-log-query-seconds*
              (let ((stream (sb-ext:process-output process)))
                (loop for line = (read-line stream nil)
                      while line do (write-line line output)))
              (sb-ext:process-wait process))
          (sb-ext:timeout ()
            (ignore-errors (sb-ext:process-kill process 9))))
        (ignore-errors (sb-ext:process-close process))
        (get-output-stream-string output)))))

(defun journal-units ()
  "The systemd units the journal holds entries for, or NIL without a journal."
  (let ((text (run-log-command '("--field" "_SYSTEMD_UNIT"))))
    (and text (uiop:split-string (string-right-trim '(#\Newline) text) :separator '(#\Newline)))))

(defun log-query-file-text (name)
  "The text of the log file NAME names under the log directory, as upstream's
heuristicsCopyFileLog finds it: NAME, NAME.log, then NAME/NAME.log; NIL when none is a file."
  (let ((leaf (car (last (remove "" (uiop:split-string name :separator "/") :test #'string=)))))
    (dolist (candidate (list name (concatenate 'string name ".log")
                             (and leaf (format nil "~A/~A.log" name leaf))))
      (when candidate
        (let ((pathname (log-query-secure-join candidate)))
          (when (and (pathname-name pathname) (probe-file pathname)
                     (not (uiop:directory-exists-p (uiop:ensure-directory-pathname pathname)))
                     (log-query-within-directory-p pathname))
            (return (with-open-file (in pathname :external-format '(:utf-8 :replacement #\?))
                      (let ((text (make-string (file-length in))))
                        (subseq text 0 (read-sequence text in)))))))))))

(defun node-log-query-text (query)
  "QUERY's logs: services in the journal from journalctl, others and files from the log directory."
  (with-output-to-string (out)
    (let* ((services (node-log-query-services query))
           (units (and services (journal-units)))
           (native (remove-if-not (lambda (service)
                                    (or (member service units :test #'string=)
                                        (member (concatenate 'string service ".service") units :test #'string=)))
                                  services)))
      (when native
        (write-string (or (run-log-command (journalctl-arguments query native)) "") out))
      (dolist (name (append (set-difference services native :test #'string=) (node-log-query-files query)))
        (let ((text (log-query-file-text name)))
          (if text
              (write-string text out)
              (format out "Error: ~A: no such file or directory~%" name)))))))

(defun kubelet-log-query-response (path)
  "Answer /logs/ in query mode when *kubelet-enable-system-log-query* is on and the request
carries a node log query, as upstream's kubelet does; NIL when it is the file server's."
  (when *kubelet-enable-system-log-query*
    (multiple-value-bind (query errors) (parse-node-log-query (hunchentoot:get-parameters*))
      (flet ((fail (code text)
               (setf (hunchentoot:header-out :x-content-type-options) "nosniff")
               (kubelet-text-response code (format nil "~A~%" text))))
        (cond
          (errors (fail 400 (log-query-errors-text errors)))
          ((null query) nil)
          ((not (member path '("/logs" "/logs/") :test #'string=))
           (fail 406 "path not allowed in query mode"))
          (t (let ((invalid (validate-node-log-query query)))
               (if invalid
                   (fail 406 (log-query-errors-text invalid))
                   (kubelet-text-response 200 (node-log-query-text query))))))))))

(defun kubelet-logs-response (path)
  "Serve the node's log directory as the kubelet's /logs/ file server does: a directory as a
sorted HTML listing, a file as itself, and a directory named without its trailing slash, or
/logs itself, as a redirect to it."
  (let ((pathname (kubelet-log-pathname path)))
    (cond
      ((or (null pathname) (equal path "/logs") (not (or (uiop:directory-exists-p pathname) (probe-file pathname))))
       (if (equal path "/logs")
           (progn (setf (hunchentoot:header-out :location) "/logs/")
                  (kubelet-text-response 301 ""))
           (kubelet-text-response 404 (format nil "404 page not found~%"))))
      ((and (uiop:directory-exists-p (uiop:ensure-directory-pathname pathname)) (not (uiop:string-suffix-p path "/")))
       (setf (hunchentoot:header-out :location) (concatenate 'string path "/"))
       (kubelet-text-response 301 ""))
      ((uiop:directory-exists-p pathname)
       (let ((names (sort (append (mapcar (lambda (directory) (concatenate 'string (car (last (pathname-directory directory))) "/"))
                                          (uiop:subdirectories pathname))
                                  (mapcar #'file-namestring (uiop:directory-files pathname)))
                          #'string<)))
         (kubelet-text-response
          200 (format nil "<!doctype html>~%<meta name=\"viewport\" content=\"width=device-width\">~%<pre>~%~{~A~}</pre>~%"
                      (mapcar (lambda (name)
                                ;; A directory's trailing slash stays a path separator in its link.
                                (let ((directory (uiop:string-suffix-p name "/")))
                                  (format nil "<a href=\"~A~:[~;/~]\">~A</a>~%"
                                          (kubelet-html-escape (hunchentoot:url-encode (if directory (subseq name 0 (1- (length name))) name)))
                                          directory (kubelet-html-escape name))))
                              names))
          "text/html; charset=utf-8")))
      (t (hunchentoot:handle-static-file pathname "text/plain; charset=utf-8")))))

(defun kubelet-endpoint-response (acceptor path method)
  "Serve PATH for a caller already allowed to read it."
  (cond
    ((and (or (equal path "/logs") (uiop:string-prefix-p "/logs/" path)) (member method '(:get :head)))
     (or (kubelet-log-query-response path) (kubelet-logs-response path)))
    ((and (equal path "/metrics/probes") (member method '(:get :head)))
     (kubelet-text-response 200 (kubelet-probe-metrics-text (funcall (kubelet-acceptor-probes-function acceptor)))
                            "text/plain; version=0.0.4; charset=utf-8"))
    ((and (equal path "/metrics/cadvisor") (member method '(:get :head)))
     (kubelet-text-response
      200 (handler-case (kubelet-cadvisor-metrics-text (funcall (kubelet-acceptor-cadvisor-function acceptor)))
            (error (condition)
              (format *error-output* "gr8s kubelet cadvisor metrics: ~A~%" condition)
              (kubelet-cadvisor-metrics-text nil)))
      "text/plain; version=0.0.4; charset=utf-8"))
    ((and (equal path "/metrics") (member method '(:get :head)))
     (kubelet-text-response
      200 (kubelet-own-metrics-text (ignore-errors (multiple-value-list (funcall (kubelet-acceptor-states-function acceptor))))
                                    (kubelet-acceptor-node-name acceptor)
                                    (ignore-errors (funcall (kubelet-acceptor-volumes-function acceptor)))
                                    (ignore-errors (funcall (kubelet-acceptor-network-metrics-function acceptor))))
      "text/plain; version=0.0.4; charset=utf-8"))
    ((and (equal path "/metrics/resource") (member method '(:get :head)))
     (let ((text (handler-case (kubelet-resource-metrics-text (funcall (kubelet-acceptor-stats-function acceptor)))
                   (error (condition)
                     (format *error-output* "gr8s kubelet resource metrics: ~A~%" condition)
                     (kubelet-resource-metrics-text nil :error t)))))
       (kubelet-text-response 200 text "text/plain; version=0.0.4; charset=utf-8")))
    ((and (equal path "/stats/summary") (member method '(:get :post)))
     (let ((only (loop for (name . value) in (hunchentoot:get-parameters*)
                       when (equal name "only_cpu_and_memory") collect value)))
       (handler-case
           (kubelet-text-response
            200 (com.inuoe.jzon:stringify
                 (kubelet-stats-summary-object (funcall (kubelet-acceptor-stats-function acceptor))
                                               :cpu-and-memory-only (equal only '("true"))))
            "application/json")
         (error (condition)
           (kubelet-text-response 500 (format nil "Internal Error: failed to get node info: ~A~%" condition))))))
    ;; As upstream's kubelet: the Pods bound to this node, as the API has them; the Pods its runtime
    ;; is running, as names, UIDs and containers; and its configuration under "kubeletconfig".
    ((and (equal path "/pods") (member method '(:get :head)))
     (kubelet-text-response 200 (com.inuoe.jzon:stringify (kubelet-pod-list (funcall (kubelet-acceptor-pods-function acceptor))))
                            "application/json"))
    ((and (equal path "/runningpods") (member method '(:get :head)))
     (kubelet-text-response 200 (com.inuoe.jzon:stringify
                                 (kubelet-pod-list (funcall (kubelet-acceptor-running-pods-function acceptor))))
                            "application/json"))
    ((and (equal path "/configz") (member method '(:get :head)))
     (kubelet-text-response 200 (com.inuoe.jzon:stringify
                                 (core-object "kubeletconfig" (or (kubelet-acceptor-config acceptor) (core-object))))
                            "application/json"))
    ;; The kubelet's log and sync-loop health checks report ok while it runs, as /healthz does.
    ((and (member path '("/healthz" "/healthz/ping" "/healthz/log" "/healthz/syncloop") :test #'equal)
          (member method '(:get :head)))
     ;; Upstream's /healthz records each check it ran for /metrics/slis; a single check's path doesn't.
     (when (equal path "/healthz") (record-kubelet-health-checks acceptor))
     (kubelet-text-response 200 "ok"))
    ((and (equal path "/metrics/slis") (member method '(:get :head)))
     (kubelet-text-response 200 (kubelet-sli-metrics-text acceptor) "text/plain; version=0.0.4; charset=utf-8"))
    (t (kubelet-text-response 404 (format nil "404 page not found~%")))))

(defun kubelet-pod-list (pods)
  "A v1 PodList of the Pod objects PODS, as the kubelet's /pods and /runningpods answer."
  (core-object "kind" "PodList" "apiVersion" "v1" "metadata" (core-object) "items" (coerce pods 'vector)))

(defun kubelet-running-pod-objects (stats-pods spec-for)
  "The Pods a runtime runs, from STATS-PODS (KUBELET-POD-STATS), as upstream's runningpods shows
them: name, namespace and UID, and each running container's name and, where SPEC-FOR (a function
of a UID) knows the Pod, image."
  (loop for pod in stats-pods
        for spec = (funcall spec-for (gr8s.kubelet::kubelet-pod-stats-uid pod))
        collect (core-object
                 "metadata" (core-object "name" (gr8s.kubelet::kubelet-pod-stats-name pod) "namespace" (gr8s.kubelet::kubelet-pod-stats-namespace pod)
                                         "uid" (gr8s.kubelet::kubelet-pod-stats-uid pod))
                 "spec" (core-object
                         "containers"
                         (coerce (loop for container in (gr8s.kubelet::kubelet-pod-stats-containers pod)
                                       for name = (gr8s.kubelet::kubelet-container-stats-name container)
                                       for declared = (and spec (find name (concatenate 'vector (gethash "initContainers" spec #())
                                                                                        (gethash "containers" spec #()))
                                                                      :test #'equal :key (lambda (c) (gethash "name" c))))
                                       collect (if declared
                                                   (core-object "name" name "image" (gethash "image" declared ""))
                                                   (core-object "name" name)))
                                 'vector))
                 "status" (core-object))))

(defparameter +kubelet-health-checks+ '("ping" "log" "syncloop")
  "The checks the kubelet's /healthz runs, as upstream installs them.")

(defun record-kubelet-health-checks (acceptor)
  "Count one run of each of the kubelet's health checks, all passing while it serves, for
/metrics/slis."
  (bt:with-lock-held ((kubelet-acceptor-health-checks-lock acceptor))
    (dolist (name +kubelet-health-checks+)
      (let ((entry (or (gethash name (kubelet-acceptor-health-checks acceptor))
                       (setf (gethash name (kubelet-acceptor-health-checks acceptor)) (list nil 0 0)))))
        (setf (first entry) "success")
        (incf (second entry))))))

(defun kubelet-sli-metrics-text (acceptor)
  "The kubelet's /metrics/slis (KEP-3466): kubernetes_healthcheck, each /healthz check's last
result, and kubernetes_healthchecks_total, how often each has passed or failed, as upstream's
slis registry has them once the checks have run."
  (let (current totals)
    (bt:with-lock-held ((kubelet-acceptor-health-checks-lock acceptor))
      (loop for name being the hash-keys of (kubelet-acceptor-health-checks acceptor)
              using (hash-value (status successes errors))
            do (push (list (list (cons "name" name) (cons "type" "healthz")) (if (equal status "success") 1 0)) current)
               (when (plusp successes)
                 (push (list (list (cons "name" name) (cons "status" "success") (cons "type" "healthz")) successes) totals))
               (when (plusp errors)
                 (push (list (list (cons "name" name) (cons "status" "error") (cons "type" "healthz")) errors) totals))))
    (with-output-to-string (out)
      (gr8s.kubelet::write-prometheus-family out "kubernetes_healthcheck"
                                             "[STABLE] This metric records the result of a single healthcheck."
                                             "gauge" current)
      (gr8s.kubelet::write-prometheus-family out "kubernetes_healthchecks_total"
                                             "[STABLE] This metric records the results of all healthcheck."
                                             "counter" totals))))

(defun kubelet-request-route (path method)
  "The kubelet route serving a request of METHOD on PATH, as upstream's restful container names
it (/logs/{logpath:*} for a log file), or NIL when none does."
  (cond ((and (uiop:string-prefix-p "/logs/" path) (member method '(:get :head))) "/logs/{logpath:*}")
        ((member path '("/logs" "/metrics" "/metrics/probes" "/metrics/cadvisor" "/metrics/resource" "/metrics/slis"
                        "/stats/summary" "/pods" "/runningpods" "/configz" "/healthz" "/healthz/ping"
                        "/healthz/log" "/healthz/syncloop")
                 :test #'equal)
         path)))

(defmethod hunchentoot:acceptor-dispatch-request ((acceptor kubelet-acceptor) request)
  "Authenticate, authorize as the kubelet's filter does, then serve the endpoint."
  (let* ((path (hunchentoot:script-name request)) (method (hunchentoot:request-method request))
         (auth (kubelet-acceptor-auth acceptor)) (node (kubelet-acceptor-node-name acceptor)))
    (handler-case
        (let ((identity (kubelet-authenticate auth *api-connection-certificate-chain*
                                              (hunchentoot:header-in :authorization request))))
          (cond
            ((null identity) (kubelet-text-response 401 "Unauthorized"))
            ((let ((verb (kubelet-request-verb method)) (subresources (kubelet-request-subresources path)))
               (unless (some (lambda (subresource) (kubelet-authorized-p auth identity verb subresource node))
                             subresources)
                 (kubelet-text-response 403 (format nil "Forbidden (user=~A, verb=~A, resource=nodes, subresource(s)=[~{~A~^ ~}])~%"
                                                    (api-identity-username identity) verb subresources)))))
            ;; KEP-2831: past the authentication and authorization filters, as upstream's
            ;; tracing filter is, each request is a SERVER span.
            (t (gr8s.otel:call-with-kubelet-server-span
                method (kubelet-request-route path method) path (hunchentoot:header-in :traceparent request)
                (lambda () (kubelet-endpoint-response acceptor path method))))))
      ((or error sb-sys:deadline-timeout sb-ext:timeout) (condition)
        (format *error-output* "gr8s kubelet request ~A: ~A~%" path condition)
        (kubelet-text-response 500 (format nil "Internal Error: ~A~%" condition))))))

(defun start-kubelet-server (&key (address "0.0.0.0") (port +kubelet-default-port+) certificate key
                                  node-name auth stats-function (cadvisor-function (constantly nil))
                                  (states-function (lambda () (values 0 nil))) (probes-function (constantly nil))
                                  (network-metrics-function (constantly ""))
                                  (volumes-function (constantly nil))
                                  (pods-function (constantly nil)) (running-pods-function (constantly nil)) config)
  "Start serving NODE-NAME's kubelet endpoints. STATS-FUNCTION returns a fresh KUBELET-NODE-STATS."
  (hunchentoot:start
   (make-instance 'kubelet-acceptor :address address :port port
                                    ;; Loaded once, so connections need not read the files.
                                    :certificate (pure-tls:load-certificate-chain certificate)
                                    :private-key (pure-tls:load-private-key key)
                                    :node-name node-name :auth auth :stats-function stats-function
                                    :cadvisor-function cadvisor-function :states-function states-function
                                    :network-metrics-function network-metrics-function
                                    :probes-function probes-function :volumes-function volumes-function
                                    :pods-function pods-function :running-pods-function running-pods-function
                                    :config config
                                    :access-log-destination nil :message-log-destination *error-output*)))

(defun stop-kubelet-server (server)
  "Stop a kubelet listener and the requests it is serving."
  (ignore-errors (hunchentoot:stop server)))

;;; The API server side: the Node proxy

(defun node-kubelet-endpoint (store name)
  "Return NAME's address and advertised kubelet port, or NIL when its kubelet serves nothing."
  (with-store-lock (store)
    (let ((node (gethash name (pod-store-nodes store))))
      (when (and node (not (node-record-api-only node)) (plusp (or (node-record-kubelet-port node) 0)))
        (values (node-reported-address node) (node-record-kubelet-port node))))))

(defvar *kubelet-proxy-credentials* nil
  "The cluster CA trust set, and the API server's kubelet client certificate and key paths, once known.")

(defun kubelet-proxy-response (store name port suffix method)
  "Forward a Node proxy read to NAME's kubelet and relay its status, type and body."
  (multiple-value-bind (address advertised) (node-kubelet-endpoint store name)
    (destructuring-bind (&optional ca certificate key) *kubelet-proxy-credentials*
      (unless (and address ca)
        (core-resource-error 503 "ServiceUnavailable" "Node ~A has no kubelet endpoint to proxy to" name))
      (let* ((raw (hunchentoot:request-uri*))
             (query (let ((question (position #\? raw))) (and question (subseq raw question))))
             (target-port (if (and port (plusp (length port)) (every #'digit-char-p port)) (parse-integer port) advertised)))
        (multiple-value-bind (code headers body)
            (handler-case
                (tls-http-request :address address :port target-port :server-name address :method method
                                  :target (concatenate 'string suffix (or query ""))
                                  :headers '(("Accept" . "*/*"))
                                  :trust-certificates (if (listp ca) ca (list ca))
                                  :client-certificate certificate :client-key key
                                  :dial (pod-network-dial name))
              (error (condition)
                (core-resource-error 503 "ServiceUnavailable" "error trying to reach the kubelet of node ~A: ~A"
                                     name (remove #\Newline (princ-to-string condition)))))
          (setf (hunchentoot:return-code*) code
                (hunchentoot:content-type*) (or (cdr (assoc "content-type" headers :test #'string=)) "text/plain"))
          body)))))

;;; The agent side

(defun agent-kubelet-runtime-store (runtime)
  "The store RUNTIME keeps the node's Pods in, or NIL."
  (and (typep runtime 'containerd-runtime) (gr8s.runtime.containerd:containerd-runtime-resource-store runtime)))

(defun agent-kubelet-pod-objects (runtime node-name)
  "The Pods bound to NODE-NAME as the node holds them, each with the status it last observed."
  (let ((store (agent-kubelet-runtime-store runtime)))
    (when store
      (loop for pod in (list-pods store)
            when (equal node-name (pod-node-name pod))
              collect (let ((object (copy-core-object (pod-to-object pod)))
                            (status (with-store-lock (store)
                                      (gethash (pod-uid pod) (pod-store-pod-observed-statuses store)))))
                        (when (hash-table-p status) (setf (gethash "status" object) (copy-core-object status)))
                        object)))))

(defun agent-kubelet-configuration (options port)
  "The parts of a KubeletConfiguration the agent's OPTIONS settle, as /configz shows them."
  (core-object "enableServer" t "port" port "readOnlyPort" 0
               "authentication" (core-object "anonymous" (core-object "enabled" nil)
                                             "webhook" (core-object "enabled" t)
                                             "x509" (core-object "clientCAFile" "ca.crt"))
               "authorization" (core-object "mode" "Webhook")
               "serializeImagePulls" (if (eq nil (getf options :serialize-image-pulls t)) nil t)
               "seccompDefault" (and (getf options :seccomp-default) t)
               "cpuManagerPolicy" (or (getf options :cpu-manager-policy) "none")
               "topologyManagerPolicy" (or (getf options :topology-manager-policy) "none")
               "memorySwap" (core-object "swapBehavior" (or (getf options :memory-swap-behavior) "NoSwap"))))

(defun start-agent-kubelet-server (options node-name runtime &key (network-metrics-function (constantly "")))
  "Start the agent's kubelet listener on OPTIONS' :listener-address (every address unless
serve says otherwise) when OPTIONS give it a port and its credentials exist, returning it,
or NIL. A port another process holds leaves the node without one, as reported."
  (let ((port (or (getf options :kubelet-port) 0))
        (directory (uiop:ensure-directory-pathname (getf options :state-directory))))
    (multiple-value-bind (certificate key client-certificate client-key) (kubelet-credential-paths directory)
      (when (and (plusp port) (not (and (probe-file certificate) (probe-file client-certificate))))
        (format *error-output* "gr8s kubelet endpoints on port ~D are off: no kubelet certificates in ~A~%"
                port (namestring directory)))
      (when (and (plusp port) (probe-file certificate) (probe-file client-certificate))
        (handler-case
            (let ((ca (first (pure-tls:load-certificate-chain (merge-pathnames "ca.crt" directory)))))
              ;; Default the delegated-review target to this node's own API server, not
              ;; the kubernetes ClusterIP VIP (10.96.0.1): a host-network component cannot
              ;; rely on ClusterIP routing from the host, which does not work on every node
              ;; (podster-shw). The local API server is always reachable, and an HA follower
              ;; redirects writes (SubjectAccessReview) to the leader, which the review now
              ;; 6443 is the API port every node serves on 0.0.0.0 (gr8s.server's
              ;; +in-cluster-api-port+, not visible to this package).
              (multiple-value-bind (api-host api-port)
                  (parse-agent-server (or (getf options :kubelet-api-server) "127.0.0.1:6443"))
                (start-kubelet-server
                 :address (getf options :listener-address "0.0.0.0")
                 :port port :certificate certificate :key key :node-name node-name
                 :auth (make-kubelet-auth :client-ca ca :api-address api-host :api-port api-port
                                          :trust-certificates (list ca)
                                          :client-certificate client-certificate :client-key client-key)
                 :stats-function (lambda () (collect-kubelet-node-stats runtime node-name))
                 :cadvisor-function (lambda () (runtime-cadvisor-entries runtime))
                 :states-function (lambda () (runtime-container-state-counts runtime))
                 :network-metrics-function network-metrics-function
                 :volumes-function (lambda () (runtime-claim-volume-paths runtime))
                 :probes-function (lambda () (and (typep runtime 'containerd-runtime)
                                                  (containerd-runtime-probes runtime)))
                 :pods-function (lambda () (agent-kubelet-pod-objects runtime node-name))
                 :running-pods-function
                 (lambda ()
                   (let ((store (agent-kubelet-runtime-store runtime)))
                     (kubelet-running-pod-objects
                      (gr8s.kubelet::runtime-kubelet-pod-stats runtime)
                      (lambda (uid)
                        (let ((pod (and store (find uid (list-pods store) :key #'pod-uid :test #'equal))))
                          (and pod (gethash "spec" (pod-to-object pod))))))))
                 :config (agent-kubelet-configuration options port))))
          (error (condition)
            (format *error-output* "gr8s kubelet endpoints on port ~D are unavailable: ~A~%" port condition)
            nil))))))
