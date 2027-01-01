;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Exercise Pod proxy resolution and actual HTTP forwarding through two owned
;;;; servers, including binary requests, status codes, headers and URI suffixes.

(in-package #:gr8s/tests)
(def-suite pod-http-proxy :in gr8s)
(in-suite pod-http-proxy)

(defclass pod-proxy-test-upstream (hunchentoot:acceptor)
  ((observations :initform nil :accessor proxy-test-observations)))

(defmethod hunchentoot:acceptor-dispatch-request ((acceptor pod-proxy-test-upstream) request)
  "Return the actual workload's response and retain what crossed its HTTP boundary."
  (let ((body (hunchentoot:raw-post-data :force-binary t)))
    (push (list :method (hunchentoot:request-method request) :uri (hunchentoot:request-uri request)
                :authorization (hunchentoot:header-in :authorization request)
                :app (hunchentoot:header-in :x-app request) :body body
                :hop (hunchentoot:header-in :x-hop request)
                :forwarded-uri (hunchentoot:header-in :x-forwarded-uri request)
                :forwarded-host (hunchentoot:header-in :x-forwarded-host request))
          (proxy-test-observations acceptor))
    (setf (hunchentoot:content-type*) "application/octet-stream")
    (cond ((equal "/echo" (hunchentoot:script-name request))
           (setf (hunchentoot:return-code*) 201) body)
          ((equal "/missing" (hunchentoot:script-name request))
           (setf (hunchentoot:return-code*) 404) "actual missing file")
          ((equal "/redirect" (hunchentoot:script-name request))
           (setf (hunchentoot:return-code*) 302 (hunchentoot:header-out :location) "/target") "actual redirect")
          ;; As a static file handler answers a conditional GET: a bare status, no length.
          ((equal "/not-modified" (hunchentoot:script-name request))
           (setf (hunchentoot:return-code*) 304) (hunchentoot:abort-request-handler))
          ((equal "/no-content" (hunchentoot:script-name request))
           (setf (hunchentoot:return-code*) 204) (hunchentoot:abort-request-handler))
          ((equal "/chunks" (hunchentoot:script-name request))
           (let ((stream (hunchentoot:send-headers)))
             (write-sequence #(0 255) stream) (finish-output stream)
             (write-sequence #(1 2 127) stream) (finish-output stream))
           nil)
          (t #(0 255 1 2 127)))))

(defun pod-proxy-test-address ()
  "Find this host's real routed address without sending a datagram to the network."
  (let ((socket (usocket:socket-connect "192.0.2.1" 9 :protocol :datagram)))
    (unwind-protect
         (format nil "~{~D~^.~}" (coerce (usocket:get-local-address socket) 'list))
      (usocket:socket-close socket))))

(defun proxy-api-request (suffix &rest options)
  "Call the real control-plane HTTP listener with environment proxying disabled."
  (apply #'drakma:http-request
         (format nil "http://127.0.0.1:~D/api/v1/namespaces/default/pods/hello/proxy~A" *http-test-port* suffix)
         :proxy nil :redirect nil :force-binary t :preserve-uri t options))

(test pod-proxy-relays-an-upgraded-connection-in-both-directions
  (with-temporary-store (store path)
    (let* ((address (pod-proxy-test-address))
           (object (com.inuoe.jzon:parse *valid-pod-json*))
           (listener (usocket:socket-listen address 0 :reuse-address t
                                                    :element-type '(unsigned-byte 8)))
           (upstream-request nil)
           (upstream-payload nil)
           (upstream-thread
             (bt:make-thread
              (lambda ()
                (let* ((socket (usocket:socket-accept listener :element-type '(unsigned-byte 8)))
                       (stream (usocket:socket-stream socket)))
                  (unwind-protect
                       (progn
                         (setf upstream-request
                               (gr8s.protocol::octets-as-ascii (gr8s.protocol::read-http-response-head stream)))
                         (write-sequence
                          (gr8s.protocol::ascii-octets
                           (format nil "HTTP/1.1 101 Switching Protocols~C~CConnection: Upgrade~C~CUpgrade: gr8s-test~C~CX-Upstream: kept~C~C~C~C"
                                   #\Return #\Linefeed #\Return #\Linefeed
                                   #\Return #\Linefeed #\Return #\Linefeed
                                   #\Return #\Linefeed))
                          stream)
                         (finish-output stream)
                         (setf upstream-payload (read-exact-octets stream 4))
                         (write-sequence (gr8s.protocol::ascii-octets "pong") stream)
                         (finish-output stream))
                    (ignore-errors (usocket:socket-close socket)))))
              :name "gr8s Pod proxy upgrade upstream"))
           (frontend nil)
           (client nil))
      (setf (gethash "containerPort" (aref (gethash "ports" (aref (gethash "containers" (gethash "spec" object)) 0)) 0))
            (usocket:get-local-port listener))
      (unwind-protect
           (progn
             (setf frontend (start-http-test-server :store store :runtime (make-fake-runtime)))
             (let ((pod (create-pod store (parse-pod object))))
               (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" address)))
             (setf client (usocket:socket-connect "127.0.0.1" *http-test-port*
                                                  :element-type '(unsigned-byte 8)))
             (let ((stream (usocket:socket-stream client)))
               (setf (sb-impl::fd-stream-timeout stream) 10.0)
               (write-sequence
                (gr8s.protocol::ascii-octets
                 (format nil "GET /api/v1/namespaces/default/pods/hello/proxy/tunnel?x=1 HTTP/1.1~C~CHost: api.example~C~CAuthorization: Bearer secret~C~CConnection: Upgrade~C~CUpgrade: gr8s-test~C~CContent-Length: 0~C~C~C~C"
                         #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed
                         #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed
                         #\Return #\Linefeed))
                stream)
               (finish-output stream)
               (multiple-value-bind (status headers)
                   (gr8s.protocol::parse-http-response-head (gr8s.protocol::read-http-response-head stream))
                 (is (= 101 status))
                 (when (= 101 status)
                   (is (equal "gr8s-test" (cdr (assoc :upgrade headers))))
                   (is (equal "kept" (cdr (assoc :x-upstream headers))))
                   (write-sequence (gr8s.protocol::ascii-octets "ping") stream)
                   (finish-output stream)
                   (is (equalp (gr8s.protocol::ascii-octets "pong") (read-exact-octets stream 4))))))
             (when upstream-request
               (bt:join-thread upstream-thread)
               (is (search "GET /tunnel?x=1 HTTP/1.1" upstream-request))
               (is (search "Upgrade: gr8s-test" upstream-request :test #'char-equal))
               (is (null (search "Authorization:" upstream-request :test #'char-equal)))
               (is (equalp (gr8s.protocol::ascii-octets "ping") upstream-payload))))
        (when client (ignore-errors (usocket:socket-close client)))
        (when frontend (stop-server frontend))
        (ignore-errors (usocket:socket-close listener))
        (when (bt:thread-alive-p upstream-thread)
          (ignore-errors (bt:destroy-thread upstream-thread)))))))

(test service-proxy-relays-an-upgraded-connection-to-a-ready-endpoint
  (with-temporary-store (store path)
    (let* ((address (pod-proxy-test-address))
           (listener (usocket:socket-listen address 0 :reuse-address t
                                                    :element-type '(unsigned-byte 8)))
           (upstream-request nil)
           (upstream-thread
             (bt:make-thread
              (lambda ()
                (let* ((socket (usocket:socket-accept listener :element-type '(unsigned-byte 8)))
                       (stream (usocket:socket-stream socket)))
                  (unwind-protect
                       (progn
                         (setf upstream-request
                               (gr8s.protocol::octets-as-ascii (gr8s.protocol::read-http-response-head stream)))
                         (write-sequence
                          (gr8s.protocol::ascii-octets
                           (format nil "HTTP/1.1 101 Switching Protocols~C~CConnection: Upgrade~C~CUpgrade: service-test~C~C~C~C"
                                   #\Return #\Linefeed #\Return #\Linefeed
                                   #\Return #\Linefeed #\Return #\Linefeed))
                          stream)
                         (finish-output stream)
                         (let ((byte (read-byte stream)))
                           (write-byte (1+ byte) stream)
                           (finish-output stream)))
                    (ignore-errors (usocket:socket-close socket)))))
              :name "gr8s Service proxy upgrade upstream"))
           (frontend nil)
           (client nil))
      (gr8s.resources::create-core-resource
       store "services"
       (gr8s.resources::core-object
        "metadata" (gr8s.resources::core-object "name" "web")
        "spec" (gr8s.resources::core-object
                "ports" (vector (gr8s.resources::core-object "name" "http" "port" 80))))
       "default")
      (gr8s.resources::create-core-resource
       store "endpointslices"
       (gr8s.resources::core-object
        "metadata" (gr8s.resources::core-object
                    "name" "web-ready"
                    "labels" (gr8s.resources::core-object "kubernetes.io/service-name" "web"))
        "addressType" "IPv4"
        "endpoints" (vector (gr8s.resources::core-object
                             "addresses" (vector address)
                             "conditions" (gr8s.resources::core-object "ready" t)))
        "ports" (vector (gr8s.resources::core-object
                         "name" "http" "port" (usocket:get-local-port listener)
                         "protocol" "TCP")))
       "default")
      (unwind-protect
           (progn
             (setf frontend (start-http-test-server :store store :runtime (make-fake-runtime))
                   client (usocket:socket-connect "127.0.0.1" *http-test-port*
                                                  :element-type '(unsigned-byte 8)))
             (let ((stream (usocket:socket-stream client)))
               (setf (sb-impl::fd-stream-timeout stream) 10.0)
               (write-sequence
                (gr8s.protocol::ascii-octets
                 (format nil "GET /api/v1/namespaces/default/services/web:http/proxy/tunnel HTTP/1.1~C~CHost: api.example~C~CConnection: Upgrade~C~CUpgrade: service-test~C~C~C~C"
                         #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed
                         #\Return #\Linefeed #\Return #\Linefeed))
                stream)
               (finish-output stream)
               (multiple-value-bind (status headers)
                   (gr8s.protocol::parse-http-response-head (gr8s.protocol::read-http-response-head stream))
                 (is (= 101 status))
                 (is (equal "service-test" (cdr (assoc :upgrade headers)))))
               (write-byte 41 stream)
               (finish-output stream)
               (is (= 42 (read-byte stream))))
             (bt:join-thread upstream-thread)
             (is (search "GET /tunnel HTTP/1.1" upstream-request)))
        (when client (ignore-errors (usocket:socket-close client)))
        (when frontend (stop-server frontend))
        (ignore-errors (usocket:socket-close listener))
        (when (bt:thread-alive-p upstream-thread)
          (ignore-errors (bt:destroy-thread upstream-thread)))))))

(test pod-proxy-target-uses-observed-uid-address-and-kubernetes-port-defaults
  (with-temporary-store (store path)
    (let ((pod (create-pod store (parse-pod *valid-pod-json*))))
      (signals kubernetes-error (gr8s.apiserver::pod-proxy-target store "default" "hello"))
      (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" "10.88.0.20"))
      (multiple-value-bind (url uid) (gr8s.apiserver::pod-proxy-target store "default" "hello")
        (is (equal "http://10.88.0.20:8080" url)) (is (equal (pod-uid pod) uid)))
      (is (equal "https://10.88.0.20:8443" (gr8s.apiserver::pod-proxy-target store "default" "https:hello:8443")))
      (dolist (id '("hello:not-a-port" "hello:0" "hello:65536" "ftp:hello:80" "a:b:c:d"))
        (signals kubernetes-error (gr8s.apiserver::pod-proxy-target store "default" id)))
      (dolist (ip '("127.0.0.1" "169.254.1.1" "0.0.0.0" "224.0.0.1" "::1" "fe80::1"))
        (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" ip))
        (signals kubernetes-error (gr8s.apiserver::pod-proxy-target store "default" "hello")))
      (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" "fd00::20"))
      (is (equal "http://[fd00::20]:8080" (gr8s.apiserver::pod-proxy-target store "default" "hello")))
      (dolist (ip '("0.1.2.3" "240.1.2.3" "::ffff:192.0.2.1"))
        (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" ip))
        (is (stringp (gr8s.apiserver::pod-proxy-target store "default" "hello")))))))

(test pod-proxy-numeric-address-policy-matches-global-unicast-classification
  (dolist (ip '("10.88.0.2" "192.0.2.1" "0.1.2.3" "240.0.0.1" "2001:db8::2" "fd00::2" "::ffff:10.88.0.2"))
    (is (not (null (gr8s.apiserver::pod-proxy-address-p ip)))))
  (dolist (ip '("0.0.0.0" "255.255.255.255" "127.1.2.3" "169.254.1.2" "224.1.2.3" "::" "::1" "fe80::2"
               "ff02::1" "::ffff:127.0.0.1" "::ffff:169.254.1.2" "not-an-address" "1:2:3:4:5:6:7:10000"))
    (is (not (gr8s.apiserver::pod-proxy-address-p ip)))))

(test pod-proxy-forwards-real-http-methods-binary-data-status-and-query
  (with-temporary-store (store path)
    (let* ((address (pod-proxy-test-address))
           (object (com.inuoe.jzon:parse *valid-pod-json*))
           (upstream (make-instance 'pod-proxy-test-upstream :address address :port 0 :access-log-destination nil))
           (frontend nil))
      (hunchentoot:start upstream)
      (setf (gethash "containerPort" (aref (gethash "ports" (aref (gethash "containers" (gethash "spec" object)) 0)) 0))
            (hunchentoot:acceptor-port upstream))
      (unwind-protect
           (progn
             (setf frontend (start-http-test-server :store store :runtime (make-fake-runtime)))
             (let ((pod (create-pod store (parse-pod object))))
               (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" address)))
             (multiple-value-bind (bytes code)
                 (proxy-api-request "/results/dns@pod_name?file=a%2Fb&x=1"
                                    :additional-headers '(("X-App" . "application-value") ("Authorization" . "Bearer api-secret")))
               (is (= 200 code)) (is (equalp #(0 255 1 2 127) bytes)))
             (let ((actual (first (proxy-test-observations upstream))))
               (is (equal "/results/dns@pod_name?file=a%2Fb&x=1" (getf actual :uri)))
               (is (equal "application-value" (getf actual :app))) (is (null (getf actual :authorization)))
               (is (equal "/api/v1/namespaces/default/pods/hello/proxy/results/dns@pod_name" (getf actual :forwarded-uri)))
               (is (equal (format nil "127.0.0.1:~D" *http-test-port*) (getf actual :forwarded-host))))
             (multiple-value-bind (bytes code)
                 (sb-sys:with-deadline (:seconds 5)
                   (proxy-api-request "/chunks" :additional-headers '(("Connection" . "X-Hop, close") ("X-Hop" . "remove-me"))))
               (is (= 200 code)) (is (equalp #(0 255 1 2 127) bytes))
               (is (null (getf (first (proxy-test-observations upstream)) :hop))))
             (dolist (method '(:post :put :patch :delete))
               (multiple-value-bind (bytes code)
                   (proxy-api-request "/echo" :method method
                                      :content (make-array 4 :element-type '(unsigned-byte 8) :initial-contents '(0 255 128 42))
                                      :content-type "application/octet-stream")
                 (is (= 201 code)) (is (equalp #(0 255 128 42) bytes))))
             (multiple-value-bind (body code) (proxy-api-request "/missing")
               (is (= 404 code)) (is (equalp (trivial-utf-8:string-to-utf-8-bytes "actual missing file") body)))
             (multiple-value-bind (body code headers) (proxy-api-request "/redirect")
               (declare (ignore body)) (is (= 302 code))
               (is (equal "/api/v1/namespaces/default/pods/hello/proxy/target" (cdr (assoc :location headers)))))
             (multiple-value-bind (body code) (proxy-api-request "/" :method :head)
               (is (= 200 code)) (is (zerop (length body))))
             (multiple-value-bind (body code) (proxy-api-request "/" :method :options)
               (is (= 200 code)) (is (equalp #(0 255 1 2 127) body))))
        (when frontend (stop-server frontend))
        (hunchentoot:stop upstream)))))

(defun proxy-api-raw-exchange (&rest suffixes)
  "Send a GET for each of SUFFIXES down one connection to the control-plane listener, the
last asking for the close, and return every byte that came back as a Latin-1 string."
  (let ((socket (usocket:socket-connect "127.0.0.1" *http-test-port* :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let ((stream (usocket:socket-stream socket)))
           (loop for (suffix . more) on suffixes
                 do (write-sequence
                     (flexi-streams:string-to-octets
                      (format nil "GET /api/v1/namespaces/default/pods/hello/proxy~A HTTP/1.1~C~CHost: 127.0.0.1~C~C~:[Connection: close~C~C~;~2*~]~C~C"
                              suffix #\Return #\Linefeed #\Return #\Linefeed more #\Return #\Linefeed
                              #\Return #\Linefeed)
                      :external-format :latin-1)
                     stream))
           (finish-output stream)
           (sb-sys:with-deadline (:seconds 10)
             (flexi-streams:octets-to-string
              (coerce (loop for byte = (read-byte stream nil) while byte collect byte) '(vector (unsigned-byte 8)))
              :external-format :latin-1)))
      (ignore-errors (usocket:socket-close socket)))))

(defun proxy-raw-reply-after-head (reply)
  "What REPLY, raw HTTP, carries after its first head."
  (let ((end (search (coerce '(#\Return #\Linefeed #\Return #\Linefeed) 'string) reply)))
    (and end (subseq reply (+ end 4)))))

(test pod-proxy-sends-nothing-after-the-head-of-a-reply-without-a-body
  ;; A client takes a 304 or a 204 as over at its blank line. A chunked terminator after
  ;; it is read as the start of the next reply on the connection (podster-j32u).
  (with-temporary-store (store path)
    (let* ((address (pod-proxy-test-address))
           (object (com.inuoe.jzon:parse *valid-pod-json*))
           (upstream (make-instance 'pod-proxy-test-upstream :address address :port 0 :access-log-destination nil))
           (frontend nil))
      (hunchentoot:start upstream)
      (setf (gethash "containerPort" (aref (gethash "ports" (aref (gethash "containers" (gethash "spec" object)) 0)) 0))
            (hunchentoot:acceptor-port upstream))
      (unwind-protect
           (progn
             (setf frontend (start-http-test-server :store store :runtime (make-fake-runtime)))
             (let ((pod (create-pod store (parse-pod object))))
               (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" address)))
             (let ((reply (proxy-api-raw-exchange "/not-modified" "/")))
               (is (uiop:string-prefix-p "HTTP/1.1 304" reply))
               (is (uiop:string-prefix-p "HTTP/1.1 200" (proxy-raw-reply-after-head reply))
                   "the reply after a 304 starts with ~S" (proxy-raw-reply-after-head reply)))
             (dolist (suffix '("/not-modified" "/no-content"))
               (let ((reply (proxy-api-raw-exchange suffix)))
                 (is (equal "" (proxy-raw-reply-after-head reply)) "~A is followed by ~S" suffix
                     (proxy-raw-reply-after-head reply))
                 (is (not (search "transfer-encoding" reply :test #'char-equal))))))
        (when frontend (stop-server frontend))
        (hunchentoot:stop upstream)))))

(test pod-proxy-routes-and-authorization-retain-the-proxy-subresource
  (dolist (path '("/api/v1/namespaces/default/pods/hello/proxy"
                  "/api/v1/namespaces/default/pods/hello/proxy/"
                  "/api/v1/namespaces/default/pods/hello/proxy/results/a@b"))
    (is (not (null (nth-value 2 (gr8s.apiserver::pod-http-proxy-route path)))))
    (multiple-value-bind (verb group resource name namespace)
        (gr8s.apiserver::kubernetes-authorization-target path :get)
      (is (equal '("get" "" "pods/proxy" "hello" "default") (list verb group resource name namespace)))))
  (is (not (nth-value 2 (gr8s.apiserver::pod-http-proxy-route "/api/v1/namespaces/default/pods/hello/proxy-other")))))

(test pod-proxy-redirects-preserve-relative-external-query-and-fragment-semantics
  (let ((target "http://10.88.0.2:8080") (prefix "/api/v1/namespaces/n/pods/p/proxy")
        (frontend "https://api.example:443"))
    (dolist (location '("../relative?x=1" "https://outside.example/path" "http://10.88.0.2:8081/other-port"))
      (is (equal location (gr8s.apiserver::pod-proxy-rewrite-location location target prefix frontend))))
    (dolist (location '("/target?x=a%2Fb#fragment" "http://10.88.0.2:8080/target?x=a%2Fb#fragment"
                        "https://api.example/target?x=a%2Fb#fragment"))
      (is (equal (concatenate 'string prefix "/target?x=a%2Fb#fragment")
                 (gr8s.apiserver::pod-proxy-rewrite-location location target prefix frontend))))))

(test pod-proxy-splits-the-set-cookies-drakma-joined
  ;; Grafana's login sets two; joined, the browser keeps only the first.
  (is (equal '("grafana_session=abc; Path=/; HttpOnly; SameSite=Lax" "grafana_session_expiry=1795471337; Path=/")
             (gr8s.apiserver::pod-proxy-split-set-cookie
              "grafana_session=abc; Path=/; HttpOnly; SameSite=Lax,grafana_session_expiry=1795471337; Path=/")))
  ;; An Expires date's comma is not the start of another cookie.
  (is (equal '("a=1; Expires=Mon, 23 Nov 2026 21:52:22 GMT; Path=/" "b=2")
             (gr8s.apiserver::pod-proxy-split-set-cookie "a=1; Expires=Mon, 23 Nov 2026 21:52:22 GMT; Path=/, b=2"))))

(test pod-proxy-rbac-requires-a-separate-scoped-proxy-grant
  (with-temporary-store (store directory)
    (service-account-test-store store "proxy-reader" "default")
    (let* ((secret (gr8s.resources::ensure-service-account-credential store "default" "proxy-reader"))
           (identity (gr8s.resources::authenticate-service-account-token store (service-account-test-token secret))))
      (labels ((grant (name resource)
                 (gr8s.resources::create-core-resource store "roles"
                   (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name)
                                     "rules" (vector (gr8s.resources::core-object "apiGroups" #("") "resources" (vector resource)
                                                                       "verbs" #("get") "resourceNames" #("hello")))) "default")
                 (gr8s.resources::create-core-resource store "rolebindings"
                   (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name)
                                     "roleRef" (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "Role" "name" name)
                                     "subjects" (vector (gr8s.resources::core-object "kind" "ServiceAccount" "name" "proxy-reader" "namespace" "default"))) "default"))
               (allowed (name namespace method)
                 (multiple-value-bind (verb group resource parsed-name parsed-namespace)
                     (gr8s.apiserver::kubernetes-authorization-target
                      (format nil "/api/v1/namespaces/~A/pods/~A/proxy/results/file" namespace name) method)
                   (gr8s.resources::service-account-authorized-p store identity verb group resource parsed-name parsed-namespace))))
        (grant "pod-reader" "pods")
        (is (not (allowed "hello" "default" :get)))
        (grant "pod-proxy-reader" "pods/proxy")
        (is (not (null (allowed "hello" "default" :get))))
        (is (not (allowed "other" "default" :get)))
        (is (not (allowed "hello" "other" :get)))
        (is (not (allowed "hello" "default" :post)))
        (gr8s.resources::delete-core-resource store "rolebindings" "default" "pod-proxy-reader")
        (is (not (allowed "hello" "default" :get)))))))

(test pod-proxy-reaches-the-pod-through-its-node-when-told-to
  (with-temporary-store (store path)
    (declare (ignore path))
    (let* ((address (pod-proxy-test-address))
           (object (com.inuoe.jzon:parse *valid-pod-json*))
           (upstream (make-instance 'pod-proxy-test-upstream :address address :port 0 :access-log-destination nil))
           (frontend nil)
           (dialled nil))
      (hunchentoot:start upstream)
      (setf (gethash "containerPort" (aref (gethash "ports" (aref (gethash "containers" (gethash "spec" object)) 0)) 0))
            (hunchentoot:acceptor-port upstream)
            (gethash "nodeName" (gethash "spec" object)) "worker-proxy")
      ;; Set, not bound: the API server answers on its own threads.
      (setf gr8s.apiserver::*pod-network-dialer*
            (lambda (node host port timeout)
              (push (list node host port) dialled)
              (usocket:socket-connect host port :element-type '(unsigned-byte 8) :timeout timeout)))
      (unwind-protect
           (progn
             (setf frontend (start-http-test-server :store store :runtime (make-fake-runtime)))
             (let ((pod (create-pod store (parse-pod object))))
               (gr8s.kubelet::save-pod-observation store pod (gr8s.resources::core-object "phase" "Running" "podIP" address)))
             (multiple-value-bind (bytes code) (proxy-api-request "/plain")
               (is (= 200 code)) (is (equalp #(0 255 1 2 127) bytes)))
             (multiple-value-bind (bytes code)
                 (sb-sys:with-deadline (:seconds 5) (proxy-api-request "/chunks"))
               (is (= 200 code)) (is (equalp #(0 255 1 2 127) bytes)))
             (multiple-value-bind (bytes code)
                 (proxy-api-request "/echo" :method :post
                                    :content (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(7 0 255))
                                    :content-type "application/octet-stream")
               (is (= 201 code)) (is (equalp #(7 0 255) bytes)))
             (is (= 3 (length dialled)))
             (is (every (lambda (call) (equal (list "worker-proxy" address (hunchentoot:acceptor-port upstream)) call))
                        dialled)))
        (setf gr8s.apiserver::*pod-network-dialer* nil)
        (when frontend (stop-server frontend))
        (hunchentoot:stop upstream)))))

(defmacro with-proxy-test-socket-pair ((near far) &body body)
  "Bind NEAR and FAR to the two ends of a real loopback TCP connection, as octet usockets."
  (let ((listener (gensym "LISTENER")))
    `(let* ((,listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t :element-type '(unsigned-byte 8)))
            (,near (usocket:socket-connect "127.0.0.1" (usocket:get-local-port ,listener)
                                           :element-type '(unsigned-byte 8)))
            (,far (usocket:socket-accept ,listener)))
       (unwind-protect (progn ,@body)
         (ignore-errors (usocket:socket-close ,near))
         (ignore-errors (usocket:socket-close ,far))
         (usocket:socket-close ,listener)))))

(defun proxy-test-read-bytes (socket count seconds)
  "COUNT octets read from SOCKET within SECONDS, or NIL when they don't come."
  (let ((buffer (make-array count :element-type '(unsigned-byte 8))))
    (handler-case (sb-sys:with-deadline (:seconds seconds)
                    (and (= count (read-sequence buffer (usocket:socket-stream socket))) buffer))
      (sb-sys:deadline-timeout () nil))))

(test pod-proxy-forwards-a-streamed-body-as-it-arrives
  ;; An event stream's first events reach the client while the backend still has
  ;; more to send, not once 16 KiB have piled up (podster-4pd9).
  (with-proxy-test-socket-pair (backend upstream)
    (with-proxy-test-socket-pair (client downstream)
      (let ((copier (bt:make-thread
                     (lambda () (handler-case
                                    (progn (gr8s.apiserver::pod-proxy-copy-body
                                            (usocket:socket-stream upstream) (usocket:socket-stream client)
                                            '((:transfer-encoding . "chunked")))
                                           :done)
                                  (error (e) e)))
                     :name "pod-proxy-copy-body test")))
        (unwind-protect
             (let ((out (usocket:socket-stream backend)))
               (write-sequence #(1 2 3 4 5) out) (finish-output out)
               (is (equalp #(1 2 3 4 5) (proxy-test-read-bytes downstream 5 2)))
               (write-sequence #(6 7) out) (finish-output out)
               (is (equalp #(6 7) (proxy-test-read-bytes downstream 2 2)))
               (usocket:socket-close backend)
               (is (eq :done (bt:join-thread copier))))
          (when (bt:thread-alive-p copier) (bt:destroy-thread copier)))))))

(test pod-proxy-lets-a-streamed-body-stay-quiet-past-the-connect-timeout
  ;; The backend's socket reads with the timeout it was connected with (10 s);
  ;; a stream quiet for longer goes on (podster-6npt).
  (with-proxy-test-socket-pair (backend upstream)
    (with-proxy-test-socket-pair (client downstream)
      (setf (sb-impl::fd-stream-timeout (usocket:socket-stream upstream)) 1.0)
      (let ((copier (bt:make-thread
                     (lambda () (handler-case
                                    (progn (gr8s.apiserver::pod-proxy-copy-body
                                            (usocket:socket-stream upstream) (usocket:socket-stream client)
                                            '((:transfer-encoding . "chunked")))
                                           :done)
                                  (error (e) e)))
                     :name "pod-proxy-copy-body test")))
        (unwind-protect
             (let ((out (usocket:socket-stream backend)))
               (write-sequence #(1) out) (finish-output out)
               (is (equalp #(1) (proxy-test-read-bytes downstream 1 2)))
               (sleep 2)
               (write-sequence #(2) out) (finish-output out)
               (is (equalp #(2) (proxy-test-read-bytes downstream 1 2)))
               (usocket:socket-close backend)
               (is (eq :done (bt:join-thread copier))))
          (when (bt:thread-alive-p copier) (bt:destroy-thread copier)))))))
