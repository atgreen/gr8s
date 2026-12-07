;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Prove OpenTelemetry tracing (podster-krg.1): W3C traceparent parsing and sampling,
;;;; configuration from OTel's environment variables, the OTLP/HTTP JSON a collector is
;;;; sent, and a Gateway that joins a client's trace, hands the backend its own span as
;;;; the parent, and exports that span -- or, with tracing off, passes the client's
;;;; trace context through untouched.

(in-package #:gr8s/tests)
(def-suite otel :in gr8s)
(in-suite otel)

(defparameter +otel-test-traceparent+ "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
(defparameter +otel-test-gateway-traceparent+ "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")

(test otel-reads-w3c-traceparents
  (multiple-value-bind (trace parent sampled) (gr8s.otel::parse-traceparent +otel-test-traceparent+)
    (is (equal "4bf92f3577b34da6a3ce929d0e0e4736" trace))
    (is (equal "00f067aa0ba902b7" parent))
    (is (eq t sampled)))
  (is (null (nth-value 2 (gr8s.otel::parse-traceparent "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"))))
  ;; A later version is read by its version-00 prefix, and may carry more after a dash.
  (is (equal "4bf92f3577b34da6a3ce929d0e0e4736"
             (gr8s.otel::parse-traceparent "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra")))
  (dolist (bad (list nil "" "garbage"
                     "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"   ; version ff is invalid
                     "00-00000000000000000000000000000000-00f067aa0ba902b7-01"   ; zero trace id
                     "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"   ; zero parent
                     "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"   ; uppercase
                     "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x")) ; v00 has no more
    (is (null (gr8s.otel::parse-traceparent bad)) "~S is refused" bad)))

(test otel-samples-as-configured
  (flet ((sample (sampler ratio trace parent)
           (gr8s.otel::otel-sample-p (gr8s.otel::make-otel-configuration :sampler sampler :ratio ratio) trace parent)))
    (let ((low "00000000000000000000000000000001") (high "0000000000000000ffffffffffffffff"))
      (is (eq t (sample "parentbased_always_on" 1d0 low :none)))
      (is (null (sample "parentbased_always_on" 1d0 low nil)) "a caller's decision not to record is kept")
      (is (eq t (sample "parentbased_always_off" 0d0 low t)) "and so is a decision to record")
      (is (null (sample "parentbased_always_off" 0d0 low :none)))
      (is (eq t (sample "traceidratio" 0.5d0 low :none)))
      (is (null (sample "traceidratio" 0.5d0 high :none)))
      (is (null (sample "always_off" 1d0 low t)) "a non-parent-based sampler ignores the caller"))))

(defmacro with-otel-environment ((&rest pairs) &body body)
  "Run BODY with the environment variables of PAIRS set (others of OTel's unset)."
  `(let ((saved (mapcar (lambda (name) (cons name (uiop:getenv name)))
                        '("OTEL_EXPORTER_OTLP_ENDPOINT" "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" "OTEL_EXPORTER_OTLP_HEADERS"
                          "OTEL_EXPORTER_OTLP_TRACES_HEADERS" "OTEL_TRACES_SAMPLER" "OTEL_TRACES_SAMPLER_ARG"
                          "OTEL_SERVICE_NAME" "OTEL_RESOURCE_ATTRIBUTES" "OTEL_SDK_DISABLED"))))
     (unwind-protect
          (progn (dolist (entry saved) (sb-posix:unsetenv (car entry)))
                 (loop for (name value) on (list ,@pairs) by #'cddr do (sb-posix:setenv name value 1))
                 ,@body)
       (dolist (entry saved)
         (if (cdr entry) (sb-posix:setenv (car entry) (cdr entry) 1) (sb-posix:unsetenv (car entry)))))))

(test otel-reads-its-configuration-from-the-environment
  (with-otel-environment ()
    (is (null (gr8s.otel::otel-endpoint (gr8s.otel::read-otel-configuration))) "off unless an endpoint is set"))
  (with-otel-environment ("OTEL_EXPORTER_OTLP_ENDPOINT" "http://collector:4318/"
                          "OTEL_EXPORTER_OTLP_HEADERS" "x-api-key=a%20b, tenant=lab"
                          "OTEL_TRACES_SAMPLER" "ParentBased_TraceIdRatio" "OTEL_TRACES_SAMPLER_ARG" "0.25"
                          "OTEL_RESOURCE_ATTRIBUTES" "deployment.environment=lab,service.name=edge")
    (let ((configuration (gr8s.otel::read-otel-configuration)))
      (is (equal "http://collector:4318/v1/traces" (gr8s.otel::otel-endpoint configuration)))
      (is (equal '(("x-api-key" . "a b") ("tenant" . "lab")) (gr8s.otel::otel-headers configuration)))
      (is (equal "parentbased_traceidratio" (gr8s.otel::otel-sampler configuration)))
      (is (= 0.25d0 (gr8s.otel::otel-ratio configuration)))
      (is (equal "edge" (cdr (assoc "service.name" (gr8s.otel::otel-resource configuration) :test #'equal)))
          "a resource attribute given wins over the default")
      (is (equal "lab" (cdr (assoc "deployment.environment" (gr8s.otel::otel-resource configuration) :test #'equal))))))
  (with-otel-environment ("OTEL_EXPORTER_OTLP_ENDPOINT" "http://collector:4318"
                          "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" "http://traces:9999/in")
    (is (equal "http://traces:9999/in" (gr8s.otel::otel-endpoint (gr8s.otel::read-otel-configuration)))))
  (with-otel-environment ("OTEL_EXPORTER_OTLP_ENDPOINT" "http://collector:4318" "OTEL_SDK_DISABLED" "true")
    (is (null (gr8s.otel::otel-endpoint (gr8s.otel::read-otel-configuration))))))

;;; A collector that keeps what it is sent

(defvar *otel-test-received* '() "Parsed OTLP requests the test collector took, newest first.")
(defvar *otel-test-received-lock* (bt:make-lock))

(defclass otel-test-collector (hunchentoot:acceptor) ())

(defmethod hunchentoot:acceptor-dispatch-request ((acceptor otel-test-collector) request)
  (let ((body (hunchentoot:raw-post-data :force-binary t)))
    (bt:with-lock-held (*otel-test-received-lock*)
      (push (list (hunchentoot:script-name request) (hunchentoot:header-in* :content-type request)
                  (hunchentoot:header-in* :x-api-key request) (com.inuoe.jzon:parse body))
            *otel-test-received*))
    (setf (hunchentoot:content-type*) "application/json")
    "{}"))

(defun otel-test-spans ()
  "Every span the test collector has been sent."
  (bt:with-lock-held (*otel-test-received-lock*)
    (loop for (nil nil nil request) in *otel-test-received*
          append (loop for resource across (gethash "resourceSpans" request)
                       append (loop for scope across (gethash "scopeSpans" resource)
                                    append (coerce (gethash "spans" scope) 'list))))))

(defun otel-test-attribute (span key)
  (let ((attribute (find key (gethash "attributes" span) :key (lambda (a) (gethash "key" a)) :test #'equal)))
    (and attribute (let ((value (gethash "value" attribute)))
                     (or (gethash "stringValue" value) (gethash "intValue" value))))))

(defmacro with-otel-collector ((endpoint &key headers) &body body)
  "Run BODY with tracing on, sending spans to a test collector whose URL binds ENDPOINT."
  `(let* ((collector (hunchentoot:start (make-instance 'otel-test-collector :address "127.0.0.1" :port 0)))
          (,endpoint (format nil "http://127.0.0.1:~D/v1/traces" (hunchentoot:acceptor-port collector)))
          (previous gr8s.otel::*otel-configuration*))
     (declare (ignorable ,endpoint))
     ;; Spans an earlier test queued are not this collector's.
     (gr8s.otel::clear-otel-queue gr8s.otel::*span-queue*)
     (gr8s.otel::clear-otel-queue gr8s.otel::*log-queue*)
     (setf *otel-test-received* '()
           gr8s.otel::*otel-configuration*
           (gr8s.otel::make-otel-configuration :endpoint ,endpoint :headers ,headers
                                               :resource '(("service.name" . "gr8s-gateway"))))
     (unwind-protect (progn ,@body)
       (setf gr8s.otel::*otel-configuration* previous)
       (hunchentoot:stop collector))))

(defun otel-test-wait-for-spans (count)
  "The collector's spans once it has COUNT of them, waiting up to ten seconds."
  (loop repeat 100
        for spans = (otel-test-spans)
        until (>= (length spans) count)
        do (sleep 0.1)
        finally (return spans)))

(test otel-sends-spans-as-otlp-json
  (with-otel-collector (endpoint :headers '(("x-api-key" . "secret")))
    (let ((span (gr8s.otel:start-server-span "GET shop/web" :traceparent +otel-test-traceparent+ :tracestate "vendor=1"
                                                            :attributes '(("http.request.method" . "GET")))))
      (gr8s.otel:span-set-attribute span "http.response.status_code" 503)
      ;; Finished by hand: END-SPAN would also queue it for the exporter thread.
      (setf (gr8s.otel::span-end-ns span) (1+ (gr8s.otel::otel-now-ns))
            (gr8s.otel::span-status-code span) 2 (gr8s.otel::span-status-message span) "HTTP 503")
      (is (gr8s.otel::export-spans (gr8s.otel::otel-configuration) (list span)))
      (destructuring-bind (path content-type key request) (first *otel-test-received*)
        (is (equal "/v1/traces" path))
        (is (equal "application/json" content-type))
        (is (equal "secret" key) "OTEL_EXPORTER_OTLP_HEADERS go with each export")
        (let* ((resource (aref (gethash "resourceSpans" request) 0))
               (sent (aref (gethash "spans" (aref (gethash "scopeSpans" resource) 0)) 0)))
          (is (equal "gr8s-gateway" (gethash "stringValue" (gethash "value" (aref (gethash "attributes" (gethash "resource" resource)) 0)))))
          (is (equal "4bf92f3577b34da6a3ce929d0e0e4736" (gethash "traceId" sent)) "ids are hex, as OTLP's JSON writes them")
          (is (equal "00f067aa0ba902b7" (gethash "parentSpanId" sent)))
          (is (equal "vendor=1" (gethash "traceState" sent)))
          (is (= 16 (length (gethash "spanId" sent))))
          (is (= 2 (gethash "kind" sent)) "a SERVER span")
          (is (stringp (gethash "startTimeUnixNano" sent)) "64-bit times are strings")
          (is (< (parse-integer (gethash "startTimeUnixNano" sent)) (parse-integer (gethash "endTimeUnixNano" sent))))
          (is (equal "503" (otel-test-attribute sent "http.response.status_code")) "integers are strings too")
          (is (= 2 (gethash "code" (gethash "status" sent))))
          (is (equal "HTTP 503" (gethash "message" (gethash "status" sent)))))))))

(defun otel-test-gateway (function)
  "Call FUNCTION with a Gateway listener's port, its echo backend proxied for app.example.com."
  (let* ((backend (hunchentoot:start (make-instance 'gw-echo-acceptor :address "127.0.0.1" :port 0)))
         (backend-port (hunchentoot:acceptor-port backend))
         (routes (list (gr8s.controllers::make-gw-route
                        :namespace "shop" :name "web" :hostnames '("app.example.com")
                        :rules (list (gr8s.controllers::make-gw-rule
                                      :matches (list (gr8s.controllers::make-gw-match :path-type :prefix :path "/"))
                                      :backends (list (gr8s.controllers::make-gw-backend :name "web" :port backend-port)))))))
         (gateway (gr8s.controllers::start-gateway-listener
                   :port 0 :router (gr8s.controllers::build-gateway-router routes)
                   :resolver (lambda (b) (declare (ignore b)) (values "127.0.0.1" backend-port)) :name "test")))
    (unwind-protect (funcall function (hunchentoot:acceptor-port gateway))
      (gr8s.controllers::stop-gateway-listener gateway)
      (hunchentoot:stop backend))))

(test otel-gateway-continues-the-clients-trace-and-exports-its-span
  (with-otel-collector (endpoint)
    (otel-test-gateway
     (lambda (port)
       (setf *gw-backend-last* nil)
       (is (= 200 (gw-raw-request port "app.example.com" "/cart"
                                  :extra-headers `(("traceparent" . ,+otel-test-gateway-traceparent+)
                                                   ("tracestate" . "vendor=1")))))
       ;; The backend continues the client's trace, with the Gateway's span as its parent.
       (let ((sent (gw-request-header-seen "traceparent")))
         (multiple-value-bind (trace parent sampled) (gr8s.otel::parse-traceparent sent)
           (is (equal "0af7651916cd43dd8448eb211c80319c" trace))
           (is (not (equal "b7ad6b7169203331" parent)))
           (is (eq t sampled))
           (is (equal "vendor=1" (gw-request-header-seen "tracestate")))
           (let ((span (find trace (otel-test-wait-for-spans 1) :key (lambda (s) (gethash "traceId" s)) :test #'equal)))
             (is (not (null span)))
             (when span
               (is (equal parent (gethash "spanId" span)) "the backend's parent is the exported span")
               (is (equal "b7ad6b7169203331" (gethash "parentSpanId" span)))
               (is (equal "GET shop/web" (gethash "name" span)))
               (is (equal "200" (otel-test-attribute span "http.response.status_code")))
               (is (equal "/cart" (otel-test-attribute span "url.path")))
               (is (equal "shop/web" (otel-test-attribute span "http.route")))
               (is (equal "127.0.0.1" (otel-test-attribute span "network.peer.address")))
               (is (= 0 (gethash "code" (gethash "status" span) 0)))))))
       ;; A request with no trace context starts a trace of its own.
       (setf *gw-backend-last* nil)
       (gw-raw-request port "app.example.com" "/fresh")
       (is (gr8s.otel::parse-traceparent (gw-request-header-seen "traceparent")))
       ;; A 404 is traced as well, by its method alone.
       (gw-raw-request port "nowhere.example.com" "/")
       (is (find "GET" (otel-test-wait-for-spans 3) :key (lambda (s) (gethash "name" s)) :test #'equal))))))

(test otel-gateway-passes-trace-context-through-when-tracing-is-off
  (let ((previous gr8s.otel::*otel-configuration*))
    (setf gr8s.otel::*otel-configuration* (gr8s.otel::make-otel-configuration :endpoint nil))
    (unwind-protect
         (otel-test-gateway
          (lambda (port)
            (setf *gw-backend-last* nil)
            (gw-raw-request port "app.example.com" "/" :extra-headers `(("traceparent" . ,+otel-test-traceparent+)))
            (is (equal +otel-test-traceparent+ (gw-request-header-seen "traceparent")))
            (setf *gw-backend-last* nil)
            (gw-raw-request port "app.example.com" "/")
            (is (null (gw-request-header-seen "traceparent")) "and starts none")))
      (setf gr8s.otel::*otel-configuration* previous))))

;;; Flow events as OTLP log records (podster-krg.2)

(defun otel-test-log-records ()
  "Every log record the test collector has been sent."
  (bt:with-lock-held (*otel-test-received-lock*)
    (loop for (path nil nil request) in *otel-test-received*
          when (equal path "/v1/logs")
            append (loop for resource across (gethash "resourceLogs" request)
                         append (loop for scope across (gethash "scopeLogs" resource)
                                      append (coerce (gethash "logRecords" scope) 'list))))))

(test otel-flow-logs-are-opt-in
  (with-otel-environment ("OTEL_EXPORTER_OTLP_ENDPOINT" "http://collector:4318")
    (is (null (gr8s.otel::otel-logs-endpoint (gr8s.otel::read-otel-configuration)))
        "a traces endpoint alone sends no flow logs"))
  (with-otel-environment ("OTEL_EXPORTER_OTLP_ENDPOINT" "http://collector:4318/" "OTEL_LOGS_EXPORTER" "otlp")
    (is (equal "http://collector:4318/v1/logs" (gr8s.otel::otel-logs-endpoint (gr8s.otel::read-otel-configuration)))))
  (with-otel-environment ("OTEL_LOGS_EXPORTER" "otlp" "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT" "http://loki:3100/otlp/v1/logs")
    (is (equal "http://loki:3100/otlp/v1/logs" (gr8s.otel::otel-logs-endpoint (gr8s.otel::read-otel-configuration))))))

(test otel-flow-events-become-log-records
  (flet ((attribute (record key)
           (let ((a (find key (gethash "attributes" record) :key (lambda (a) (gethash "key" a)) :test #'equal)))
             (and a (let ((v (gethash "value" a))) (or (gethash "stringValue" v) (gethash "intValue" v)))))))
    ;; A policy drop leaving a Pod: WARN, the Pod as source, the peer as destination.
    (let ((record (gr8s.otel::flow-log-record
                   (com.inuoe.jzon:parse "{\"time\":\"2026-11-25T19:51:59.070606Z\",\"node\":\"gr8s-local\",\"verdict\":\"DROPPED\",
                     \"reason\":\"policy\",\"direction\":\"egress\",\"protocol\":\"TCP\",\"namespace\":\"cave\",\"pod\":\"cave-0\",
                     \"podAddress\":\"10.80.32.2\",\"podPort\":41000,\"peerAddress\":\"192.0.73.2\",\"peerPort\":443,
                     \"peerName\":\"secure.gravatar.com\",\"policies\":[\"cave/deny-out\"]}"))))
      (is (= 13 (gethash "severityNumber" record)))
      (is (equal "1795636319070606000" (gethash "timeUnixNano" record)) "the event's own time, to the microsecond")
      (is (search "DROPPED cave/cave-0 -> secure.gravatar.com:443 TCP (policy)" (gethash "stringValue" (gethash "body" record))))
      (is (equal "10.80.32.2" (attribute record "source.address")))
      (is (equal "443" (attribute record "destination.port")))
      (is (equal "tcp" (attribute record "network.transport")))
      (is (equal "cave/deny-out" (attribute record "gr8s.flow.policies")))
      (is (null (gethash "traceId" record))))
    ;; A Gateway request: INFO, its HTTP attributes, and the trace it was recorded in.
    (let ((record (gr8s.otel::flow-log-record
                   (com.inuoe.jzon:parse "{\"time\":\"2026-11-25T19:00:00Z\",\"verdict\":\"FORWARDED\",\"direction\":\"ingress\",
                     \"protocol\":\"TCP\",\"namespace\":\"cave\",\"pod\":\"cave-0\",\"peerAddress\":\"10.77.77.10\",
                     \"l7\":{\"method\":\"GET\",\"host\":\"cave.lab\",\"path\":\"/\",\"code\":200,\"latencyNs\":742000000,
                     \"route\":\"cave/cave\",\"traceId\":\"5da861bf3c5419a485b367745c0597f6\"}}"))))
      (is (= 9 (gethash "severityNumber" record)))
      (is (equal "5da861bf3c5419a485b367745c0597f6" (gethash "traceId" record)))
      (is (equal "200" (attribute record "http.response.status_code")))
      (is (equal "742" (attribute record "gr8s.gateway.latency_ms")))
      (is (equal "10.77.77.10" (attribute record "source.address")) "the client sent the request in"))))

(test otel-flow-records-name-the-program-rule-and-gr8-run
  ;; gr8's point is per-program permissions, yet the record left out the program, the
  ;; rule that refused it, and whose run it was (podster-6f37, podster-344t).
  (flet ((attribute (record key)
           (let ((a (find key (gethash "attributes" record) :key (lambda (a) (gethash "key" a)) :test #'equal)))
             (and a (gethash "stringValue" (gethash "value" a))))))
    (let* ((flow (com.inuoe.jzon:parse "{\"time\":\"2026-12-01T19:00:00Z\",\"verdict\":\"DROPPED\",\"reason\":\"policy\",
                   \"direction\":\"egress\",\"protocol\":\"TCP\",\"namespace\":\"gr8-alice\",\"pod\":\"gr8-claude-ab12c\",
                   \"l7\":{\"type\":\"egress\",\"host\":\"github.com\",\"process\":\"/usr/bin/curl\",
                   \"rule\":\"github.com may be reached only by /usr/bin/git, not /usr/bin/curl\"}}"))
           (labels (com.inuoe.jzon:parse "{\"gr8s.io/gr8-user\":\"alice\",\"gr8s.io/gr8-command\":\"claude\",
                     \"gr8s.io/gr8-run\":\"gr8-claude-ab12c\",\"app\":\"other\"}"))
           (record (gr8s.otel::flow-log-record flow :pod-labels labels)))
      (is (equal "/usr/bin/curl" (attribute record "process.executable.path")))
      (is (search "may be reached only by /usr/bin/git" (attribute record "gr8s.flow.rule")))
      (is (equal "alice" (attribute record "gr8.user")))
      (is (equal "claude" (attribute record "gr8.command")))
      (is (equal "gr8-claude-ab12c" (attribute record "gr8.run")))
      (is (null (attribute record "app")) "only gr8's labels")
      ;; A flow the control plane enriched carries its Pod's labels itself.
      (setf (gethash "podLabels" flow) labels)
      (is (equal "alice" (attribute (gr8s.otel::flow-log-record flow) "gr8.user"))))
    ;; A Pod that isn't a gr8 run gets none of them.
    (is (null (attribute (gr8s.otel::flow-log-record
                          (com.inuoe.jzon:parse "{\"time\":\"2026-12-01T19:00:00Z\",\"verdict\":\"FORWARDED\",\"pod\":\"web\"}")
                          :pod-labels (com.inuoe.jzon:parse "{\"app\":\"web\"}"))
                         "gr8.user")))))

(test otel-flow-logs-go-to-the-logs-endpoint
  (with-otel-collector (endpoint)
    (setf (gr8s.otel::otel-logs-endpoint gr8s.otel::*otel-configuration*)
          (concatenate 'string (subseq endpoint 0 (search "/v1/traces" endpoint)) "/v1/logs"))
    (gr8s.otel:emit-flow-log (com.inuoe.jzon:parse "{\"time\":\"2026-11-25T19:00:00Z\",\"verdict\":\"FORWARDED\",
      \"direction\":\"egress\",\"protocol\":\"UDP\",\"pod\":\"p\",\"namespace\":\"n\",\"peerAddress\":\"1.1.1.1\",\"peerPort\":53}"))
    (let ((records (loop repeat 100 for r = (otel-test-log-records) until r do (sleep 0.1) finally (return r))))
      (is (= 1 (length records)))
      (let ((request (fourth (find "/v1/logs" *otel-test-received* :key #'first :test #'equal))))
        (is (equal "gr8s-flows"
                   (gethash "stringValue" (gethash "value" (find "service.name"
                                                                 (gethash "attributes" (gethash "resource" (aref (gethash "resourceLogs" request) 0)))
                                                                 :key (lambda (a) (gethash "key" a)) :test #'equal)))))))
    ;; With flow logs off, nothing is queued.
    (setf (gr8s.otel::otel-logs-endpoint gr8s.otel::*otel-configuration*) nil)
    (gr8s.otel:emit-flow-log (com.inuoe.jzon:parse "{\"verdict\":\"FORWARDED\"}"))
    (is (zerop (gr8s.otel::otel-queue-count gr8s.otel::*log-queue*)))))

;;; API server tracing (KEP-647)

(test apiserver-tracing-configuration-is-read-and-checked-as-upstream
  (flet ((parse (&rest pairs)
           (gr8s.otel::parse-tracing-configuration
            (apply #'gr8s.resources::core-object "apiVersion" "apiserver.config.k8s.io/v1" "kind" "TracingConfiguration" pairs))))
    (let ((defaults (parse)))
      (is (equal "localhost" (gr8s.otel::tracing-host defaults)))
      (is (= 4317 (gr8s.otel::tracing-port defaults)))
      (is (= 0 (gr8s.otel::tracing-sampling-rate-per-million defaults))))
    (let ((set (parse "endpoint" "dns:///collector.example:4317" "samplingRatePerMillion" 1000000)))
      (is (equal "collector.example" (gr8s.otel::tracing-host set)))
      (is (= 1000000 (gr8s.otel::tracing-sampling-rate-per-million set))))
    (signals error (parse "samplingRatePerMillion" -1))
    (signals error (parse "samplingRatePerMillion" 1000001))
    (signals error (parse "endpoint" "no-port"))
    (signals error (gr8s.otel::parse-tracing-configuration
                    (gr8s.resources::core-object "apiVersion" "v1" "kind" "TracingConfiguration"))))
  ;; From a YAML file, as --tracing-config-file names it.
  (let ((path (format nil "/tmp/gr8s-tracing-~D.yaml" (random 1000000000))))
    (unwind-protect
         (progn
           (with-open-file (out path :direction :output :if-exists :supersede)
             (format out "apiVersion: apiserver.config.k8s.io/v1~%kind: TracingConfiguration~%endpoint: 127.0.0.1:4318~%samplingRatePerMillion: 250~%"))
           (let ((configuration (gr8s.otel:load-tracing-configuration-file path)))
             (is (= 4318 (gr8s.otel::tracing-port configuration)))
             (is (= 250 (gr8s.otel::tracing-sampling-rate-per-million configuration)))))
      (ignore-errors (delete-file path)))))

(test apiserver-spans-sample-by-parent-then-by-rate
  (let ((gr8s.otel::*apiserver-tracing* nil))
    (is (null (gr8s.otel:start-apiserver-span :get "/api"))))
  (let ((sampled "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
        (unsampled "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00"))
    (let ((gr8s.otel::*apiserver-tracing* (gr8s.otel::make-tracing-configuration :sampling-rate-per-million 0)))
      ;; A new trace at rate 0 isn't recorded, but a sampled caller's is.
      (is-false (gr8s.otel::span-sampled-p (gr8s.otel:start-apiserver-span :get "/api")))
      (let ((span (gr8s.otel:start-apiserver-span :get "/api/v1/pods" :traceparent sampled :user-agent "kubectl")))
        (is-true (gr8s.otel::span-sampled-p span))
        (is (equal "0af7651916cd43dd8448eb211c80319c" (gr8s.otel::span-trace-id span)))
        (is (equal "b7ad6b7169203331" (gr8s.otel::span-parent-span-id span)))
        (is (equal "KubernetesAPI" (gr8s.otel::span-name span)))
        (is (equal "GET" (cdr (assoc "http.request.method" (gr8s.otel::span-attributes span) :test #'equal))))))
    (let ((gr8s.otel::*apiserver-tracing* (gr8s.otel::make-tracing-configuration :sampling-rate-per-million 1000000)))
      (is-true (gr8s.otel::span-sampled-p (gr8s.otel:start-apiserver-span :get "/api")))
      (is-false (gr8s.otel::span-sampled-p (gr8s.otel:start-apiserver-span :get "/api" :traceparent unsampled)))))
  ;; TraceIDRatioBased reads the trace ID's last eight bytes.
  (is-true (gr8s.otel::tracing-ratio-sampled-p "ffffffffffffffff0000000000000001" 1))
  (is-false (gr8s.otel::tracing-ratio-sampled-p "00000000000000008000000000000000" 500000)))

(test apiserver-spans-reach-an-otlp-grpc-collector
  (let* ((received '()) (lock (bt:make-lock))
         (server (ag-grpc:make-grpc-server 0 :host "127.0.0.1")))
    (gr8s.otlp.trace.v1::register-trace-service-service
     server :export-handler (lambda (request context)
                              (declare (ignore context))
                              (bt:with-lock-held (lock) (push request received))
                              (make-instance 'gr8s.otlp.trace.v1::export-trace-service-response)))
    (let ((thread (bt:make-thread (lambda () (ag-grpc:server-start server)) :name "test otlp collector")))
      (unwind-protect
           (progn
             (loop repeat 500 until (ag-grpc::server-socket server) do (sleep 0.01))
             (let* ((port (usocket:get-local-port (ag-grpc::server-socket server)))
                    (gr8s.otel::*apiserver-tracing*
                      (gr8s.otel::make-tracing-configuration :host "127.0.0.1" :port port
                                                             :sampling-rate-per-million 1000000))
                    (span (gr8s.otel:start-apiserver-span
                           :post "/api/v1/namespaces/default/pods"
                           :traceparent "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")))
               (gr8s.otel::span-set-attribute span "http.response.status_code" 503)
               (setf (gr8s.otel::span-end-ns span) (gr8s.otel::otel-now-ns) (gr8s.otel::span-status-code span) 2)
               (is-true (gr8s.otel::export-apiserver-spans (list span)))
               (let* ((request (bt:with-lock-held (lock) (first received)))
                      (resource-spans (first (gr8s.otlp.trace.v1::resource-spans request)))
                      (sent (first (gr8s.otlp.trace.v1::spans (first (gr8s.otlp.trace.v1::scope-spans resource-spans)))))
                      (attributes (gr8s.otlp.trace.v1::attributes (gr8s.otlp.trace.v1::resource resource-spans))))
                 (is (equalp (ironclad:hex-string-to-byte-array "0af7651916cd43dd8448eb211c80319c")
                             (gr8s.otlp.trace.v1::trace-id sent)))
                 (is (equalp (ironclad:hex-string-to-byte-array "b7ad6b7169203331")
                             (gr8s.otlp.trace.v1::parent-span-id sent)))
                 (is (equal "KubernetesAPI" (gr8s.otlp.trace.v1::name sent)))
                 (is (= 2 (gr8s.otlp.trace.v1::kind sent)))
                 (is (= 2 (gr8s.otlp.trace.v1::code (gr8s.otlp.trace.v1::status sent))))
                 (is (find 503 (gr8s.otlp.trace.v1::attributes sent)
                           :key (lambda (kv) (gr8s.otlp.trace.v1::int-value (gr8s.otlp.trace.v1::value kv)))))
                 (is (find "apiserver" attributes
                           :key (lambda (kv) (gr8s.otlp.trace.v1::string-value (gr8s.otlp.trace.v1::value kv)))
                           :test #'equal)))))
        (ignore-errors (ag-grpc:server-stop server))
        (ignore-errors (bt:join-thread thread))))))

(test api-requests-get-a-span-that-joins-the-callers-trace
  (with-temporary-store (store directory)
    (values directory)
    (let* ((spans '()) (lock (bt:make-lock))
           (previous gr8s.otel::*apiserver-tracing*)
           (previous-queue gr8s.otel::*apiserver-span-queue*)
           (server (start-server :address "127.0.0.1" :port 0 :store store :runtime (make-fake-runtime))))
      ;; Set, not bound: the listener's threads read the global values.
      (setf gr8s.otel::*apiserver-tracing* (gr8s.otel::make-tracing-configuration :sampling-rate-per-million 0)
            gr8s.otel::*apiserver-span-queue*
            (gr8s.otel::make-otel-queue "test apiserver spans"
                                        (lambda (batch) (bt:with-lock-held (lock) (setf spans (append spans batch))) t)))
      (unwind-protect
           (progn
             (drakma:http-request (format nil "http://127.0.0.1:~D/api" (hunchentoot:acceptor-port server))
                                  :additional-headers
                                  '(("traceparent" . "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")))
             (loop repeat 100
                   until (bt:with-lock-held (lock) (find "KubernetesAPI" spans :test #'equal :key #'gr8s.otel::span-name))
                   do (sleep 0.1))
             (let ((span (bt:with-lock-held (lock) (find "KubernetesAPI" spans :test #'equal :key #'gr8s.otel::span-name))))
               (is-true span)
               (when span
                 (is (equal "0af7651916cd43dd8448eb211c80319c" (gr8s.otel::span-trace-id span)))
                 (is (equal "/api" (cdr (assoc "url.path" (gr8s.otel::span-attributes span) :test #'equal))))
                 (is (eql 200 (cdr (assoc "http.response.status_code" (gr8s.otel::span-attributes span) :test #'equal)))))))
        (setf gr8s.otel::*apiserver-tracing* previous
              gr8s.otel::*apiserver-span-queue* previous-queue)
        (stop-server server)))))

;;; Kubelet tracing (KEP-2831)

(test kubelet-tracing-configuration-is-the-kubelet-tracing-block
  ;; The kubelet configuration's tracing block has no apiVersion or kind.
  (let ((configuration (gr8s.otel::parse-tracing-configuration
                        (gr8s.resources::parse-yaml "endpoint: collector:4317
samplingRatePerMillion: 250
") :embedded t)))
    (is (equal "collector" (gr8s.otel::tracing-host configuration)))
    (is (= 4317 (gr8s.otel::tracing-port configuration)))
    (is (= 250 (gr8s.otel::tracing-sampling-rate-per-million configuration))))
  (is (= 0 (gr8s.otel::tracing-sampling-rate-per-million
            (gr8s.otel::parse-tracing-configuration (gr8s.resources::parse-yaml "{}") :embedded t))))
  (signals error (gr8s.otel::parse-tracing-configuration
                  (gr8s.resources::parse-yaml "samplingRatePerMillion: 1000001") :embedded t))
  (signals error (gr8s.otel::parse-tracing-configuration
                  (gr8s.resources::parse-yaml "endpoint: nowhere") :embedded t))
  ;; The API server's file still needs its apiVersion and kind.
  (signals error (gr8s.otel::parse-tracing-configuration (gr8s.resources::parse-yaml "{}"))))

(defmacro with-kubelet-test-tracing ((spans &key (rate 1000000)) &body body)
  "Run BODY with the kubelet traced at RATE as node test-node, its finished spans
collected in SPANS rather than exported."
  `(let ((,spans '()) (queue-lock (bt:make-lock))
         (previous-queue gr8s.otel::*kubelet-span-queue*))
     (setf gr8s.otel::*kubelet-span-queue*
           (gr8s.otel::make-otel-queue "test kubelet spans"
                                       (lambda (batch) (bt:with-lock-held (queue-lock) (setf ,spans (append ,spans batch))) t)))
     (gr8s.otel::configure-kubelet-tracing
      (gr8s.otel::make-tracing-configuration :sampling-rate-per-million ,rate) "test-node")
     (flet ((wait-for-spans (count)
              (loop repeat 100 until (>= (bt:with-lock-held (queue-lock) (length ,spans)) count) do (sleep 0.1))
              (bt:with-lock-held (queue-lock) ,spans)))
       (declare (ignorable #'wait-for-spans))
       (unwind-protect (progn ,@body)
         (gr8s.otel::configure-kubelet-tracing nil nil)
         (setf gr8s.otel::*kubelet-span-queue* previous-queue)))))

(defun kubelet-test-span (spans name)
  (find name spans :key #'gr8s.otel::span-name :test #'equal))

(test cri-calls-are-client-spans-under-the-pod-sync-that-carry-its-trace
  (let* ((server (ag-grpc:make-grpc-server 0 :host "127.0.0.1")) (thread nil)
         (traceparents '()) (fail nil))
    (ag-grpc:server-register-handler
     server "/runtime.v1.RuntimeService/Version"
     (lambda (request context)
       (declare (ignore request))
       (push (cdr (assoc "traceparent" (ag-grpc::context-request-headers context) :test #'equal)) traceparents)
       (if fail
           (error 'ag-grpc::grpc-status-error :code ag-grpc:+grpc-status-unavailable+ :message "down")
           (make-instance 'gr8s.cri.v1::version-response :runtime-name "test")))
     :request-type 'gr8s.cri.v1::version-request :response-type 'gr8s.cri.v1::version-response)
    (with-kubelet-test-tracing (spans)
      (unwind-protect
           (progn
             (setf thread (bt:make-thread (lambda () (ag-grpc:server-start server))))
             (is-true (wait-until (lambda () (eq :running (ag-grpc::server-state server)))))
             (flet ((version ()
                      (let ((channel (ag-grpc:make-channel "127.0.0.1" (usocket:get-local-port (ag-grpc::server-socket server))
                                                           :timeout 5)))
                        ;; As make-unix-grpc-channel does for a CRI channel.
                        (funcall gr8s.protocol::*cri-channel-hook* channel)
                        (unwind-protect
                             (nth-value 1 (gr8s.cri.v1::runtime-service-version
                                           (gr8s.cri.v1::make-runtime-service-stub channel)
                                           (make-instance 'gr8s.cri.v1::version-request)))
                          (ag-grpc:channel-close channel)))))
               (funcall gr8s.kubelet::*pod-sync-tracer* "syncPod" '(("k8s.pod.name" . "web"))
                        (lambda () (version) (setf fail t) (ignore-errors (version)))))
             (let* ((spans (wait-for-spans 3))
                    (sync (kubelet-test-span spans "syncPod"))
                    (calls (remove "syncPod" spans :key #'gr8s.otel::span-name :test #'equal)))
               (is (= 2 (length calls)))
               (is-true sync)
               (when (and sync (= 2 (length calls)))
                 (is (equal "web" (cdr (assoc "k8s.pod.name" (gr8s.otel::span-attributes sync) :test #'equal))))
                 (dolist (call calls)
                   (is (equal "runtime.v1.RuntimeService/Version" (gr8s.otel::span-name call)))
                   (is (= 3 (gr8s.otel::span-kind call)))
                   (is (equal (gr8s.otel::span-trace-id sync) (gr8s.otel::span-trace-id call)))
                   (is (equal (gr8s.otel::span-span-id sync) (gr8s.otel::span-parent-span-id call)))
                   (is (equal "runtime.v1.RuntimeService"
                              (cdr (assoc "rpc.service" (gr8s.otel::span-attributes call) :test #'equal))))
                   (is (equal "Version" (cdr (assoc "rpc.method" (gr8s.otel::span-attributes call) :test #'equal))))
                   ;; containerd continues the trace from the call's own span.
                   (is (member (gr8s.otel::span-traceparent call) traceparents :test #'equal)))
                 (let ((statuses (mapcar (lambda (call)
                                           (cdr (assoc "rpc.grpc.status_code" (gr8s.otel::span-attributes call)
                                                       :test #'equal)))
                                         calls)))
                   (is (equal (list ag-grpc:+grpc-status-ok+ ag-grpc:+grpc-status-unavailable+)
                              (sort (copy-list statuses) #'<))))
                 (is (= 1 (count 2 calls :key #'gr8s.otel::span-status-code))))))
        (ignore-errors (ag-grpc:server-stop server))
        (when thread (ignore-errors (bt:join-thread thread)))))))

(test pod-syncs-are-spans-only-when-the-kubelet-is-traced
  (with-temporary-store (store directory)
    (values directory)
    (let* ((reconciler (make-reconciler store (make-fake-runtime)))
           (pod (create-pod store (parse-pod *valid-pod-json*))))
      ;; Untraced, nothing is hooked in.
      (is (null gr8s.kubelet::*pod-sync-tracer*))
      (is (null gr8s.protocol::*cri-channel-hook*))
      (with-kubelet-test-tracing (spans)
        (reconcile-pod reconciler "default" "hello")
        (let ((sync (kubelet-test-span (wait-for-spans 1) "syncPod")))
          (is-true sync)
          (when sync
            (is (null (gr8s.otel::span-parent-span-id sync)))
            (is (equal (pod-uid pod) (cdr (assoc "k8s.pod.uid" (gr8s.otel::span-attributes sync) :test #'equal))))
            (is (equal "default/hello" (cdr (assoc "k8s.pod" (gr8s.otel::span-attributes sync) :test #'equal))))
            (is (equal "default" (cdr (assoc "k8s.namespace.name" (gr8s.otel::span-attributes sync) :test #'equal)))))))
      (is (null gr8s.kubelet::*pod-sync-tracer*)))))

(test kubelet-spans-are-sampled-by-rate-and-exported-as-the-kubelet
  (with-kubelet-test-tracing (spans :rate 0)
    ;; A rate of 0 samples no new trace, and a sync's calls follow it.
    (gr8s.otel::call-with-kubelet-span "syncPod" '() (lambda () (gr8s.otel::end-kubelet-span (gr8s.otel::start-kubelet-span "child"))))
    (sleep 0.3)
    (is (null (bt:with-lock-held (queue-lock) spans))))
  (let* ((gr8s.otel::*kubelet-tracing-node-name* "node-a")
         (sync (gr8s.otel::%make-span :trace-id "0af7651916cd43dd8448eb211c80319c" :span-id "b7ad6b7169203331"
                                      :name "syncPod" :kind 1 :start-ns 1 :end-ns 2))
         (call (gr8s.otel::%make-span :trace-id "0af7651916cd43dd8448eb211c80319c" :span-id "c7ad6b7169203331"
                                      :parent-span-id "b7ad6b7169203331" :name "runtime.v1.RuntimeService/Version"
                                      :kind 3 :start-ns 1 :end-ns 2
                                      :scope gr8s.otel::+otelgrpc-instrumentation-scope+))
         (request (gr8s.otel::kubelet-trace-request (list sync call)))
         (resource-spans (first (gr8s.otlp.trace.v1::resource-spans request)))
         (attributes (mapcar (lambda (kv) (cons (gr8s.otlp.trace.v1::key kv)
                                                (gr8s.otlp.trace.v1::string-value (gr8s.otlp.trace.v1::value kv))))
                             (gr8s.otlp.trace.v1::attributes (gr8s.otlp.trace.v1::resource resource-spans))))
         (scopes (gr8s.otlp.trace.v1::scope-spans resource-spans)))
    (is (equal "kubelet" (cdr (assoc "service.name" attributes :test #'equal))))
    (is (equal "node-a" (cdr (assoc "host.name" attributes :test #'equal))))
    (is (equal (list "k8s.io/kubernetes/pkg/kubelet" gr8s.otel::+otelgrpc-instrumentation-scope+)
               (mapcar (lambda (scope) (gr8s.otlp.trace.v1::name (gr8s.otlp.trace.v1::scope scope))) scopes)))
    (is (equal '(1 1) (mapcar (lambda (scope) (length (gr8s.otlp.trace.v1::spans scope))) scopes)))))

;; KEP-647: a webhook call is a child span of the request's, upstream's "Call validating webhook"
;; or "Call mutating webhook", and the webhook gets that span's traceparent.
(test webhook-calls-are-child-spans-that-pass-the-trace-on
  (let* ((spans '())
         (gr8s.otel::*apiserver-span-queue*
           (gr8s.otel::make-otel-queue "test spans" (lambda (batch) (setf spans (append spans batch)) t)))
         (parent (gr8s.otel::%make-span :trace-id "0af7651916cd43dd8448eb211c80319c" :span-id "b7ad6b7169203331"
                                        :sampled-p t :name "KubernetesAPI" :start-ns 0))
         (sent nil)
         (attributes (gr8s.apiserver::make-admission-attributes
                      :operation "CREATE" :plural "configmaps" :namespace "alpha" :name "x" :uid "uid-1")))
    (with-replaced-functions ((gr8s.apiserver::admission-https-post
                               (lambda (&rest arguments &key traceparent &allow-other-keys)
                                 (declare (ignore arguments))
                                 (setf sent traceparent)
                                 (values 200 (trivial-utf-8:string-to-utf-8-bytes "{\"response\":{\"allowed\":true}}")))))
      (gr8s.apiserver::call-admission-webhook-traced
       nil nil (gr8s.resources::core-object "name" "check.example.com" "timeoutSeconds" 5
                                            "clientConfig" (gr8s.resources::core-object "url" "https://webhook.example.com/check"))
       "{}" attributes nil parent))
    (let ((span (loop repeat 100
                      for found = (find "Call validating webhook"
                                        (append spans (gr8s.otel::otel-queue-items gr8s.otel::*apiserver-span-queue*))
                                        :test #'equal :key #'gr8s.otel::span-name)
                      when found return found
                      do (sleep 0.1))))
      (is-true span)
      (when span
        (is (equal "0af7651916cd43dd8448eb211c80319c" (gr8s.otel::span-trace-id span)))
        (is (equal "b7ad6b7169203331" (gr8s.otel::span-parent-span-id span)))
        (is (equal "check.example.com" (cdr (assoc "webhook" (gr8s.otel::span-attributes span) :test #'equal))))
        (is (equal "CREATE" (cdr (assoc "operation" (gr8s.otel::span-attributes span) :test #'equal))))
        (is (equal (format nil "00-0af7651916cd43dd8448eb211c80319c-~A-01" (gr8s.otel::span-span-id span)) sent))))
    ;; An untraced request starts no span and sends no traceparent.
    (setf sent :unset)
    (with-replaced-functions ((gr8s.apiserver::admission-https-post
                               (lambda (&rest arguments &key traceparent &allow-other-keys)
                                 (declare (ignore arguments))
                                 (setf sent traceparent)
                                 (values 200 (trivial-utf-8:string-to-utf-8-bytes "{}")))))
      (gr8s.apiserver::call-admission-webhook-traced
       nil nil (gr8s.resources::core-object "name" "check.example.com" "timeoutSeconds" 5
                                            "clientConfig" (gr8s.resources::core-object "url" "https://webhook.example.com/check"))
       "{}" attributes nil nil))
    (is (null sent))))

;; KEP-647: a traced request's store operations are child spans of its span, as upstream's
;; etcd3 store starts "Create etcd3" and "Get etcd3"; a failed one is an error span.
(test traced-store-operations-are-child-spans
  (with-temporary-store (store directory)
  (values directory)
  (let* ((spans '())
         (gr8s.otel::*apiserver-span-queue*
           (gr8s.otel::make-otel-queue "test spans" (lambda (batch) (setf spans (append spans batch)) t)))
         (parent (gr8s.otel::%make-span :trace-id "0af7651916cd43dd8448eb211c80319c" :span-id "b7ad6b7169203331"
                                        :sampled-p t :name "KubernetesAPI" :start-ns 0)))
    ;; Untraced, the store starts no span.
    (gr8s.resources::create-core-resource
     store "configmaps" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "plain")) "default")
    (let ((gr8s.otel:*apiserver-current-span* parent)
          (gr8s.resources::*storage-span-function* #'gr8s.otel:call-with-storage-span))
      (gr8s.resources::create-core-resource
       store "configmaps" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "traced")) "default")
      (gr8s.resources::get-core-resource store "configmaps" "default" "traced")
      (gr8s.resources::list-core-resources store "configmaps" "default")
      (gr8s.resources::update-core-resource store "configmaps" "default" "traced"
                                            (lambda (object) (setf (gethash "data" object) (gr8s.resources::core-object "a" "b")) object))
      (signals gr8s.model::kubernetes-error (gr8s.resources::get-core-resource store "configmaps" "default" "missing"))
      (gr8s.resources::delete-core-resource store "configmaps" "default" "traced"))
    (let ((all (loop repeat 100
                     for found = (append spans (reverse (gr8s.otel::otel-queue-items gr8s.otel::*apiserver-span-queue*)))
                     when (= 6 (length found)) return found
                     do (sleep 0.1))))
      (is (equal '("Create store" "Get store" "List store" "Update store" "Get store" "Delete store")
                 (mapcar #'gr8s.otel::span-name all)))
      (dolist (span all)
        (is (equal "0af7651916cd43dd8448eb211c80319c" (gr8s.otel::span-trace-id span)))
        (is (equal "b7ad6b7169203331" (gr8s.otel::span-parent-span-id span)))
        (is (equal "configmaps" (cdr (assoc "resource" (gr8s.otel::span-attributes span) :test #'equal)))))
      (is (equal "traced" (cdr (assoc "name" (gr8s.otel::span-attributes (first all)) :test #'equal))))
      (is (= 2 (gr8s.otel::span-status-code (fifth all))))
      (is (/= 2 (gr8s.otel::span-status-code (second all))))))))

;; KEP-2831: a kubelet request past authorization is a SERVER span named for its method and
;; route, as otelrestful's filter starts one, joining the caller's trace.
(test kubelet-requests-are-server-spans-named-for-their-route
  (is (equal "/logs/{logpath:*}" (gr8s.apiserver::kubelet-request-route "/logs/syslog" :get)))
  (is (equal "/stats/summary" (gr8s.apiserver::kubelet-request-route "/stats/summary" :post)))
  (is (null (gr8s.apiserver::kubelet-request-route "/nothing" :get)))
  (is (null (gr8s.otel::start-kubelet-server-span :get "/pods" "/pods")))
  (with-kubelet-test-tracing (spans :rate 0)
    (let ((span (gr8s.otel::start-kubelet-server-span
                 :get "/pods" "/pods" :traceparent "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")))
      (is (equal "GET /pods" (gr8s.otel::span-name span)))
      (is (= 2 (gr8s.otel::span-kind span)))
      (is (equal "0af7651916cd43dd8448eb211c80319c" (gr8s.otel::span-trace-id span)))
      (is (equal "b7ad6b7169203331" (gr8s.otel::span-parent-span-id span)))
      (is (equal "/pods" (cdr (assoc "http.route" (gr8s.otel::span-attributes span) :test #'equal))))
      (gr8s.otel::end-kubelet-server-span span 503)
      (is (= 2 (gr8s.otel::span-status-code span)))
      (is (eql 503 (cdr (assoc "http.response.status_code" (gr8s.otel::span-attributes span) :test #'equal)))))
    ;; No route: the span is named for the method alone; a new trace is sampled by rate.
    (let ((span (gr8s.otel::start-kubelet-server-span :get nil "/nothing")))
      (is (equal "GET" (gr8s.otel::span-name span)))
      (is-false (gr8s.otel::span-sampled-p span)))))

;; KEP-2831: once a Pod's containers have stopped for good, a pass over it is syncTerminatedPod.
(test terminated-pod-syncs-are-sync-terminated-pod-spans
  (with-temporary-store (store directory)
    (values directory)
    (let* ((reconciler (make-reconciler store (make-fake-runtime)))
           (pod (create-pod store (parse-pod *valid-pod-json*))))
      (is (equal "syncPod" (gr8s.kubelet::pod-sync-span-name reconciler pod)))
      (gr8s.controllers::update-pod-observed-status store pod (gr8s.resources::core-object "phase" "Succeeded"))
      (is (equal "syncTerminatedPod" (gr8s.kubelet::pod-sync-span-name reconciler pod))))))
