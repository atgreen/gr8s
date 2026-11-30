;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; The node's signing agent (podster-0ii.4). A SecurityProfile rule of type
;;;; SigningKey lets the Pods it selects sign with a key they never hold: git in a gr8
;;;; sandbox runs ssh-keygen -Y sign, which asks the agent at SSH_AUTH_SOCK, and that is
;;;; this node's socket. Who connects is the kernel's word (SO_PEERCRED), never what they
;;;; claim: the node finds the Pod whose containers hold the peer's process and hands the
;;;; connection, with that Pod's key, to `gr8s-ssh agent`, which signs SSHSIG blobs in the
;;;; rule's namespaces and nothing else. A process in no Pod with a SigningKey gets nothing.
;;;; Each signature is a flow event naming the rule, the namespace and the key, and the
;;;; hash of what was signed; never the key itself.

(in-package #:gr8s.controllers)

(defparameter *signing-agent-socket-path* "/run/gr8s/ssh-agent.sock"
  "Where the node's signing agent listens. Outside the state directory, which only root
may enter, so a gr8 sandbox, which sees the host's / as its own, can reach it.")

(defstruct signing-agent path socket thread (stopping nil))

(defun signing-flow-object (peer rule report)
  "The flow event for one signature the agent made for the Pod at PEER with RULE's key,
from REPORT, what gr8s-ssh agent said of it."
  (core-object "verdict" "FORWARDED" "direction" "egress" "protocol" "UNIX"
               "podAddress" peer "peerAddress" "" "peerPort" 0
               "l7" (core-object "type" "signature" "injected" rule
                                 "namespace" (gethash "namespace" report "")
                                 "key" (gethash "key" report "")
                                 "hashAlgorithm" (gethash "hashAlgorithm" report "")
                                 "messageHash" (gethash "messageHash" report ""))))

(defun signing-agent-note (line peer rule)
  "Handle one LINE gr8s-ssh agent wrote on stderr: a signature's report, which joins the
flow stream, or anything else, which goes to the node's log."
  (let ((report (and (plusp (length line)) (char= #\{ (char line 0))
                     (ignore-errors (com.inuoe.jzon:parse line)))))
    (if (hash-table-p report)
        (let ((sink *gateway-flow-sink*))
          (when sink (ignore-errors (funcall sink (signing-flow-object peer rule report)))))
        (format *error-output* "gr8s signing agent for ~A: ~A~%" peer line))))

(defun signing-agent-relay (client preamble peer rule)
  "Hand CLIENT, a connection to the agent socket, to gr8s-ssh agent with PREAMBLE, and
relay between them until either ends, reporting each signature as the Pod at PEER's
under RULE."
  (let ((program (egress-ssh-bastion-program))
        (stream (egress-socket-stream client))
        (process nil))
    (unwind-protect
         (progn
           (unless program (error "no gr8s-ssh to sign with"))
           (setf process (sb-ext:run-program program '("agent") :wait nil :input :stream :output :stream
                                                                :error :stream))
           (let ((in (sb-ext:process-input process))
                 (out (sb-ext:process-output process))
                 (err (sb-ext:process-error process)))
             (write-sequence (gr8s.resources:stringify-to-utf-8-bytes preamble) in)
             (write-byte 10 in)
             (force-output in)
             (let ((up (bt:make-thread (lambda ()
                                         (ignore-errors (egress-copy-body stream in :close))
                                         (ignore-errors (close in)))
                                       :name "gr8s signing agent"))
                   (notes (bt:make-thread (lambda ()
                                            (ignore-errors
                                             (loop for line = (read-line err nil nil)
                                                   while line
                                                   do (signing-agent-note line peer rule))))
                                          :name "gr8s signing agent reports")))
               (ignore-errors (egress-copy-body out stream :close))
               (ignore-errors (sb-bsd-sockets:socket-close client))
               (ignore-errors (bt:join-thread up))
               (ignore-errors (bt:join-thread notes)))))
      (ignore-errors (sb-bsd-sockets:socket-close client))
      (when process
        (ignore-errors (sb-ext:process-kill process 15))
        (ignore-errors (sb-ext:process-wait process))
        (ignore-errors (sb-ext:process-close process))))))

(defun serve-signing-agent-connection (client resolve)
  "Serve CLIENT as RESOLVE says for the process that connected: RESOLVE takes its PID and
returns NIL, refusing it, or (values preamble pod-address rule-name)."
  (handler-case
      (multiple-value-bind (preamble peer rule)
          (funcall resolve (nth-value 0 (gr8s.network::agent-cni-peer-credentials client)))
        (if preamble
            (signing-agent-relay client preamble peer rule)
            (ignore-errors (sb-bsd-sockets:socket-close client))))
    (error (condition)
      (ignore-errors (sb-bsd-sockets:socket-close client))
      (format *error-output* "gr8s signing agent: ~A~%" condition))))

(defun start-signing-agent (resolve &key (path *signing-agent-socket-path*))
  "Listen at PATH for processes wanting a signature, serving each connection as RESOLVE
says (serve-signing-agent-connection)."
  (let ((socket (make-instance 'sb-bsd-sockets:local-socket :type :stream :protocol 0)))
    (ensure-directories-exist (uiop:pathname-directory-pathname path) :mode #o755)
    (ignore-errors (delete-file path))
    (sb-bsd-sockets:socket-bind socket path)
    (sb-bsd-sockets:socket-listen socket 16)
    ;; Anyone may connect; which Pod they are in, and so what they get, is the kernel's word.
    (sb-posix:chmod path #o666)
    (let ((agent (make-signing-agent :path path :socket socket)))
      (setf (signing-agent-thread agent)
            (bt:make-thread
             (lambda ()
               (loop until (signing-agent-stopping agent)
                     do (when (sb-sys:wait-until-fd-usable (sb-bsd-sockets:socket-file-descriptor socket) :input 0.2)
                          (handler-case
                              (let ((client (sb-bsd-sockets:socket-accept socket)))
                                (when client
                                  (bt:make-thread (lambda () (serve-signing-agent-connection client resolve))
                                                  :name "gr8s signing agent connection")))
                            (error (condition)
                              (unless (signing-agent-stopping agent)
                                (format *error-output* "gr8s signing agent: ~A~%" condition)))))))
             :name "gr8s signing agent"))
      agent)))

(defun stop-signing-agent (agent)
  "Stop listening, and remove the socket. Connections already handed to gr8s-ssh agent
end with their clients."
  (setf (signing-agent-stopping agent) t)
  (ignore-errors (sb-bsd-sockets:socket-close (signing-agent-socket agent)))
  (let ((thread (signing-agent-thread agent)))
    (when (and thread (not (eq thread (bt:current-thread))))
      (ignore-errors (bt:join-thread thread))))
  (ignore-errors (delete-file (signing-agent-path agent))))
