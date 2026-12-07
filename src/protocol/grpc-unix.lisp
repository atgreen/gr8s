;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Own Unix gRPC sockets across HTTP/2 negotiation and release partially
;;;; constructed transports on errors, deadlines and asynchronous cancellation.

(in-package #:gr8s.protocol)

(defvar *cri-channel-hook* nil
  "A function of each new CRI channel, or NIL. Kubelet tracing (KEP-2831) sets it to add its
interceptor, which gives each CRI call a span and passes its trace context to the runtime.")

#+sbcl
(defun make-unix-grpc-channel (path &key (timeout 30) cri)
  "Open an ag-gRPC channel over the Unix socket at PATH: a filesystem path, or an abstract socket
named after a leading @, as upstream's gRPC dialer takes \"@name\". CRI says the channel carries
CRI calls, which *CRI-CHANNEL-HOOK* sees."
  (let ((native-socket
          (if (uiop:string-prefix-p "@" path)
              (make-instance 'sb-bsd-sockets:local-abstract-socket :type :stream)
              (make-instance 'sb-bsd-sockets:local-socket :type :stream :protocol 0)))
        (wrapped-socket nil)
        (channel nil)
        (ready nil))
    (unwind-protect
        (progn
          (sb-bsd-sockets:socket-connect native-socket (if (uiop:string-prefix-p "@" path) (subseq path 1) path))
          (let ((stream
                  (sb-bsd-sockets:socket-make-stream
                   native-socket :input t :output t
                   :element-type '(unsigned-byte 8)
                   :buffering :full)))
            (setf wrapped-socket
                  (make-instance 'usocket:stream-usocket
                                 :socket native-socket :stream stream))
            (let ((connection
                    (make-instance 'ag-http2:http2-connection
                                   :socket wrapped-socket
                                   :stream stream
                                   :tls-p nil
                                   :client-p t)))
              (setf (ag-http2:connection-multiplexer connection)
                    (ag-http2::make-stream-multiplexer :client-p t))
              (ag-http2::connection-handshake connection)
              (setf channel
                    (ag-grpc:make-channel "localhost" 0
                                          :connect nil
                                          :timeout timeout)
                    (ag-grpc:channel-connection channel) connection)))
          (let ((hook *cri-channel-hook*))
            (when (and cri hook) (funcall hook channel)))
          (setf ready t)
          channel)
      ;; A deadline or private cancellation condition need not be an ERROR.
      ;; Do not transfer ownership until the whole constructor has succeeded.
      (unless ready
        (if wrapped-socket
            (ignore-errors (usocket:socket-close wrapped-socket))
            (ignore-errors (sb-bsd-sockets:socket-close native-socket :abort t)))))))

#-sbcl
(defun make-unix-grpc-channel (path &key (timeout 30) cri)
  "Report the unsupported native Unix transport on other Lisp implementations."
  (declare (ignore path timeout cri))
  (error "gr8s's Unix gRPC transport currently requires SBCL"))
