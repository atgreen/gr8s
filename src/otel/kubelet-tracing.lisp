;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Kubelet tracing (KEP-2831). `--kubelet-tracing-config-file` takes the kubelet
;;;; configuration's tracing block (a TracingConfiguration: an OTLP/gRPC endpoint,
;;;; localhost:4317 by default, and samplingRatePerMillion, 0 by default). Each pass over
;;;; a Pod the node runs is then a syncPod span, or syncTerminatingPod while the Pod is
;;;; deleted, and each CRI call a CLIENT span named for its method, as otelgrpc names it,
;;;; the child of the pass that made it. A CRI call carries its span's W3C traceparent in
;;;; its metadata, so a containerd with tracing on continues the trace. Spans are sampled
;;;; as upstream's ParentBased(TraceIDRatioBased) sampler does and go to the collector in
;;;; batches as service kubelet on the node's name. Without the file nothing is traced.

(in-package #:gr8s.otel)

(defvar *kubelet-tracing* nil
  "The kubelet's TracingConfiguration, from --kubelet-tracing-config-file, or NIL: no spans.")

(defvar *kubelet-tracing-node-name* nil "The node the kubelet's spans come from: their host.name.")

(defvar *kubelet-span-queue* (make-otel-queue "kubelet spans" (lambda (spans) (export-kubelet-spans spans)))
  "The kubelet's finished, sampled spans on their way to the collector.")

(defvar *kubelet-current-span* nil
  "The kubelet span the current thread is inside, the parent of the spans it starts.")

(defparameter +kubelet-instrumentation-scope+ "k8s.io/kubernetes/pkg/kubelet")

(defparameter +otelgrpc-instrumentation-scope+
  "go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc")

(defun start-kubelet-span (name &key (kind 1) attributes scope)
  "A span named NAME of KIND (1 INTERNAL, 3 CLIENT) under *KUBELET-CURRENT-SPAN*, or a new
trace's root sampled by the configured rate; NIL when the kubelet isn't traced."
  (let ((configuration *kubelet-tracing*) (parent *kubelet-current-span*))
    (when configuration
      (let ((trace-id (if parent (span-trace-id parent) (otel-random-id 16))))
        (%make-span :trace-id trace-id :span-id (otel-random-id 8)
                    :parent-span-id (and parent (span-span-id parent))
                    :sampled-p (if parent
                                   (span-sampled-p parent)
                                   (tracing-ratio-sampled-p trace-id (tracing-sampling-rate-per-million configuration)))
                    :name name :kind kind :scope scope :start-ns (otel-now-ns)
                    :attributes (reverse attributes))))))

(defun end-kubelet-span (span &key error message)
  "Finish SPAN, an error when ERROR, and queue it when sampled."
  (when span
    (setf (span-end-ns span) (otel-now-ns))
    (when error (setf (span-status-code span) 2 (span-status-message span) message))
    (when (span-sampled-p span) (otel-enqueue *kubelet-span-queue* span))
    span))

(defun call-with-kubelet-span (name attributes thunk)
  "THUNK's values, called inside an INTERNAL span NAME with ATTRIBUTES; the span is an error
when THUNK exits abnormally."
  (let ((span (start-kubelet-span name :attributes attributes :scope +kubelet-instrumentation-scope+))
        (finished nil))
    (unwind-protect
         (multiple-value-prog1 (let ((*kubelet-current-span* (or span *kubelet-current-span*)))
                                 (funcall thunk))
           (setf finished t))
      (end-kubelet-span span :error (not finished) :message (unless finished "sync did not finish")))))

;;; HTTP server

(defparameter +otelrestful-instrumentation-scope+
  "go.opentelemetry.io/contrib/instrumentation/github.com/emicklei/go-restful/otelrestful")

(defun start-kubelet-server-span (method route path &key traceparent)
  "A SERVER span for a request of METHOD on the kubelet's PATH, served by ROUTE (NIL when no
route serves it), as otelrestful's filter starts one: named for the method and route, joining
the trace TRACEPARENT names; NIL when the kubelet isn't traced."
  (let ((configuration *kubelet-tracing*))
    (when configuration
      (multiple-value-bind (trace-id parent sampled) (parse-traceparent traceparent)
        (let ((trace-id (or trace-id (otel-random-id 16)))
              (method (string-upcase (string method))))
          (%make-span :trace-id trace-id :span-id (otel-random-id 8) :parent-span-id parent
                      :sampled-p (if parent
                                     sampled
                                     (tracing-ratio-sampled-p trace-id (tracing-sampling-rate-per-million configuration)))
                      :name (if route (format nil "~A ~A" method route) method)
                      :kind 2 :scope +otelrestful-instrumentation-scope+ :start-ns (otel-now-ns)
                      :attributes (reverse (remove nil (list (cons "http.request.method" method)
                                                             (cons "url.path" path)
                                                             (and route (cons "http.route" route)))))))))))

(defun end-kubelet-server-span (span status-code)
  "Finish the kubelet SERVER SPAN with the response's STATUS-CODE, an error for a 5xx."
  (when span
    (span-set-attribute span "http.response.status_code" status-code)
    (end-kubelet-span span :error (and (integerp status-code) (>= status-code 500)))))

(defun call-with-kubelet-server-span (method route path traceparent thunk)
  "THUNK's values, called inside the kubelet SERVER span for a request of METHOD on PATH served
by ROUTE; the CRI calls it makes are the span's children, and the status it answered with
finishes the span."
  (let ((span (start-kubelet-server-span method route path :traceparent traceparent)))
    (if (null span)
        (funcall thunk)
        (unwind-protect (let ((*kubelet-current-span* span)) (funcall thunk))
          (end-kubelet-server-span span (ignore-errors (hunchentoot:return-code*)))))))

;;; CRI calls

(defclass cri-tracing-interceptor (ag-grpc:client-interceptor) ()
  (:documentation "Gives each call on a CRI channel a CLIENT span and sends its traceparent."))

(defun grpc-method-span-name (method)
  "The span name otelgrpc gives the call of METHOD, a /service/method path: without its
leading slash."
  (string-left-trim "/" method))

(defmethod ag-grpc:client-interceptor-call-start ((interceptor cri-tracing-interceptor) call-info)
  (let* ((name (grpc-method-span-name (or (getf call-info :method) "")))
         (slash (position #\/ name :from-end t))
         (span (start-kubelet-span
                name :kind 3 :scope +otelgrpc-instrumentation-scope+
                     :attributes (list (cons "rpc.system" "grpc")
                                       (cons "rpc.service" (if slash (subseq name 0 slash) name))
                                       (cons "rpc.method" (if slash (subseq name (1+ slash)) ""))))))
    (when (and span (getf call-info :metadata))
      (ag-grpc:metadata-set (getf call-info :metadata) "traceparent" (span-traceparent span)))
    span))

(defmethod ag-grpc:client-interceptor-call-end ((interceptor cri-tracing-interceptor) call-info span response error)
  (declare (ignore call-info))
  (when span
    (let ((code (cond ((null error) ag-grpc:+grpc-status-ok+)
                      ((typep error 'ag-grpc:grpc-status-error) (ag-grpc:grpc-status-error-code error))
                      (t ag-grpc:+grpc-status-unknown+))))
      (span-set-attribute span "rpc.grpc.status_code" code)
      (end-kubelet-span span :error (/= code ag-grpc:+grpc-status-ok+)
                             :message (and error (princ-to-string error)))))
  response)

(defvar *cri-tracing-interceptor* (make-instance 'cri-tracing-interceptor))

(defun add-cri-tracing (channel)
  "Trace the calls on the new CRI CHANNEL."
  (ag-grpc:channel-add-interceptor channel *cri-tracing-interceptor*))

;;; Configuration and export

(defun configure-kubelet-tracing (configuration node-name)
  "Trace the kubelet as CONFIGURATION, a TRACING-CONFIGURATION, says, its spans from NODE-NAME;
NIL CONFIGURATION turns tracing off."
  (setf *kubelet-tracing-node-name* node-name
        *kubelet-tracing* configuration
        gr8s.protocol::*cri-channel-hook* (and configuration #'add-cri-tracing)
        gr8s.kubelet::*pod-sync-tracer* (and configuration #'call-with-kubelet-span)))

(defun kubelet-trace-request (spans)
  "The ExportTraceServiceRequest carrying SPANS from the kubelet."
  (otlp-trace-request "kubelet"
                      (or *kubelet-tracing-node-name* (ignore-errors (machine-instance)) "unknown")
                      +kubelet-instrumentation-scope+ spans))

(defun export-kubelet-spans (spans)
  "Send SPANS to the kubelet's collector over OTLP/gRPC; true when it took them."
  (let ((configuration *kubelet-tracing*))
    (when configuration
      (export-otlp-trace-request configuration (kubelet-trace-request spans)))))
