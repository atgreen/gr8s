;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; gr8s's Kubernetes DNS policy over the standalone cl-dns-proxy library.
;;;;
;;;; The bounded UDP/TCP forwarding proxy -- its server threads, forward cache,
;;;; metrics, resolv.conf parsing and the authoritative-reply helpers -- now lives
;;;; in cl-dns-proxy (installed via ocicl).  That proxy answers a single decoded
;;;; question through a caller-supplied RESOLVER returning (ANSWERS HANDLED-P
;;;; RCODE), and forwards everything else upstream.  gr8s supplies the cluster
;;;; resolver (see MAKE-CLUSTER-DNS-RESOLVER in kubelet/service-dns.lisp), which
;;;; is what makes this a Kubernetes resolver rather than a plain forwarder; this
;;;; file keeps the cluster-specific constants and the reserved API-service answer
;;;; that resolver is built from, and re-homes the library's proxy API into the
;;;; gr8s composition package so existing callers reach it unchanged.

(in-package #:gr8s.foundation)

(eval-when (:compile-toplevel :load-toplevel :execute)
  (let ((symbols (mapcar (lambda (name)
                           (or (find-symbol name '#:cl-dns-proxy)
                               (error "cl-dns-proxy does not provide ~A, which gr8s requires." name)))
                         '("ANSWER-DNS-QUERY" "CACHED-DNS-FORWARD" "CALL-WITH-DNS-SERVER"
                           "DNS-FORWARD-CACHE" "DNS-METRICS" "DNS-METRICS-TEXT" "DNS-RESPONSE-CODE"
                           "DNS-SERVER" "DNS-SERVER-PORT" "DNS-UPSTREAMS-FOR-PACKET"
                           "FORWARD-DNS-TCP" "FORWARD-DNS-UDP" "HOST-DNS-UPSTREAMS"
                           "MAKE-DNS-FORWARD-CACHE" "MAKE-DNS-METRICS" "PARSE-RESOLV-CONF-UPSTREAMS"
                           "START-DNS-SERVER" "STOP-DNS-SERVER"
                           ;; DNS-name helpers gr8s builds its cluster policy from.
                           "CANONICAL-DNS-NAME" "DNS-NAME-IN-ZONE-P"))))
    (shadowing-import symbols '#:gr8s.foundation)
    (export symbols '#:gr8s.foundation)))

(defconstant +dns-name-error+ 3)

(defparameter +dns-cluster-zone+ "cluster.local")
(defparameter +dns-kubernetes-service+
  "kubernetes.default.svc.cluster.local")
(defparameter +dns-kubernetes-service-address+ #(10 96 0 1))
(defvar *node-gateway-address* "169.254.1.1"
  "The link-local node gateway every routed Pod's default route and DNS go through, held
by the gr8s-gateway dummy interface. Set once at startup by SET-NODE-GATEWAY, before any
interface, DNS server or eBPF program uses it.")

(defvar *node-egress-proxy-address* "169.254.1.2"
  "The node's egress proxy and egress DNS gate: the address after the node gateway.")

(defun link-local-ipv4-octets (address)
  "ADDRESS's four octets when it is a dotted IPv4 address in 169.254.0.0/16, else NIL."
  (let ((parts (ignore-errors (mapcar #'parse-integer (uiop:split-string address :separator ".")))))
    (and (= 4 (length parts)) (every (lambda (part) (<= 0 part 255)) parts)
         (= 169 (first parts)) (= 254 (second parts))
         parts)))

(defun set-node-gateway (address)
  "Make ADDRESS the node gateway and the next address the egress proxy. Both must be
usable link-local host addresses: 169.254.1.0 to 169.254.254.253."
  (let ((octets (link-local-ipv4-octets address)))
    (unless (and octets (<= 1 (third octets) 254) (<= 1 (fourth octets) 253))
      (error "The node gateway ~S must be a link-local IPv4 address from 169.254.1.1 to ~
169.254.254.253 (the next address is the node's egress proxy)" address))
    (setf *node-gateway-address* (format nil "~{~D~^.~}" octets)
          *node-egress-proxy-address* (format nil "~{~D~^.~}" (append (butlast octets)
                                                                    (list (1+ (fourth octets))))))))

(defun choose-node-gateway (taken)
  "The first of 169.254.1.1, 169.254.2.1, ... whose pair (it and the next address) is
not in TAKEN, the addresses this host already reaches through, such as its default
gateway when the host is itself a gr8s Pod or VM."
  (loop for third from 1 to 254
        for gateway = (format nil "169.254.~D.1" third)
        unless (or (member gateway taken :test #'string=)
                   (member (format nil "169.254.~D.2" third) taken :test #'string=))
          return gateway))

(defun ipv4-network-order-integer (address)
  "ADDRESS's 32 bits as eBPF loads them from a packet or socket: network order."
  (let ((octets (mapcar #'parse-integer (uiop:split-string address :separator "."))))
    (loop for octet in octets for shift from 0 by 8 sum (ash octet shift))))

(defun ipv4-host-order-integer (address)
  "ADDRESS's 32 bits most significant first, as ntohl gives them."
  (let ((octets (mapcar #'parse-integer (uiop:split-string address :separator "."))))
    (loop for octet in octets for shift downfrom 24 by 8 sum (ash octet shift))))

(defun node-address-forms (forms)
  "FORMS with the node address placeholders the eBPF program sources use replaced by
this node's values: %NODE-GATEWAY% (host order), %NODE-GATEWAY-NETWORK-ORDER%,
%NODE-PROXY-NETWORK-ORDER%, and %NODE-PROXY-DNS-PAIR% (port 53 and the proxy, as the
socket LB's pair word holds them). Placeholders match by name, in any package."
  (let ((values `(("%NODE-GATEWAY%" . ,(ipv4-host-order-integer *node-gateway-address*))
                  ("%NODE-GATEWAY-NETWORK-ORDER%" . ,(ipv4-network-order-integer *node-gateway-address*))
                  ("%NODE-PROXY-NETWORK-ORDER%" . ,(ipv4-network-order-integer *node-egress-proxy-address*))
                  ("%NODE-PROXY-DNS-PAIR%" . ,(logior (ash #x3500 32)
                                                      (ipv4-network-order-integer *node-egress-proxy-address*))))))
    (labels ((walk (form)
               (cond ((and (symbolp form) form (not (keywordp form)))
                      (let ((value (assoc (symbol-name form) values :test #'string=)))
                        (if value (cdr value) form)))
                     ((consp form) (cons (walk (car form)) (walk (cdr form))))
                     (t form))))
      (walk forms))))
(defparameter +dns-pod-searches+
  '("default.svc.cluster.local" "svc.cluster.local" "cluster.local"))
(defparameter +dns-pod-options+ '("ndots:5"))

(defun kubernetes-service-answer (question)
  "Return the reserved API Service A record for an A question."
  (when (= (0conf:question-qtype question) 0conf:+type-a+)
    (list (make-instance '0conf:a-record
                         :name (0conf:question-name question)
                         :address +dns-kubernetes-service-address+
                         :ttl 30))))
