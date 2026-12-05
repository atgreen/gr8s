;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Make a container's hostPort and a Service's node port real. The agent listens
;;;; on the node's address and relays each TCP connection, SCTP association or UDP
;;;; flow to a Pod, for
;;;; as long as that Pod is a current target. The relay is in userspace, so a Pod
;;;; sees the node rather than the original client as the source, except where an
;;;; externalTrafficPolicy Local node port keeps it. Node ports honour
;;;; externalTrafficPolicy as kube-proxy does, and a Local LoadBalancer's
;;;; healthCheckNodePort answers whether this node has ready endpoints.

(in-package #:gr8s.network)

(defstruct host-port-forwarder
  "A listening port and where it currently relays to: an (address . port) TARGET,
or a (plan . chooser) whose function maps the client's address to one."
  listener thread (target nil) (stopping nil) (protocol "TCP"))

(defparameter +udp-relay-idle-seconds+ 30
  "A UDP flow's relay socket closes after this long without traffic.")

(defun forwarder-target-for (forwarder client-address)
  "Resolve FORWARDER's current destination for a client at CLIENT-ADDRESS, or NIL."
  (let ((target (host-port-forwarder-target forwarder)))
    (cond
          ;; A node port keeps the plan its chooser was made from beside it.
          ((and (consp target) (functionp (cdr target))) (funcall (cdr target) client-address))
          (t target))))

(defun host-port-relay (source destination)
  "Copy octets from SOURCE to DESTINATION until end of stream, then pass on the half-close."
  (let ((buffer (make-array 16384 :element-type '(unsigned-byte 8))))
    (handler-case
        (loop
          (multiple-value-bind (data length) (sb-bsd-sockets:socket-receive source buffer nil)
            (declare (ignore data))
            (when (or (null length) (zerop length)) (return))
            (let ((sent 0))
              (loop while (< sent length)
                    do (incf sent (sb-bsd-sockets:socket-send destination (subseq buffer sent length) (- length sent)))))))
      (error () nil))
    (ignore-errors (sb-bsd-sockets:socket-shutdown destination :direction :output))))

(defun host-port-socket-protocol (protocol)
  "The socket protocol keyword for a Kubernetes PROTOCOL."
  (cond ((equal protocol "UDP") :udp) ((equal protocol "SCTP") :sctp) (t :tcp)))

;;; Keeping the client's address for externalTrafficPolicy Local
;;;
;;; kube-proxy keeps an outside client's source address when a node port's policy is
;;; Local. A userspace relay can too: its upstream socket is IP_TRANSPARENT and bound to
;;; the client's address, so the Pod sees the client. The Pod's replies are addressed to
;;; that non-local address, so a policy rule matching exactly the relayed flow (Pod
;;; address and port to the client address and the relay's port) sends them to a table
;;; whose only route makes every address local, and the transparent socket receives
;;; them. Without CAP_NET_ADMIN, or on a kernel without port-matching rules, the relay
;;; falls back to the node's own address.

(sb-alien:define-alien-routine ("setsockopt" %relay-setsockopt) sb-alien:int
  (fd sb-alien:int) (level sb-alien:int) (option sb-alien:int)
  (value (* sb-alien:int)) (length sb-alien:unsigned-int))

(defparameter +transparent-reply-table+ 231
  "The routing table whose one route delivers relayed replies to the relay's transparent sockets.")

(defparameter +transparent-reply-priority+ 90
  "The policy rule priority of relayed reply rules, ahead of the main table's 32766.")

(defvar *transparent-relay-state* nil
  "NIL until first needed, then :ready once the reply table is in place or :unavailable.")

(defvar *transparent-relay-lock* (bt:make-lock "gr8s transparent relay"))

(defun ensure-transparent-reply-route ()
  "Install the reply table's route, once; return true when transparent relaying can work."
  (bt:with-lock-held (*transparent-relay-lock*)
    (unless *transparent-relay-state*
      (setf *transparent-relay-state*
            (handler-case
                (progn
                  ;; RTM_NEWROUTE, CREATE | REPLACE: local 0.0.0.0/0 dev lo in the reply table.
                  (call-rtnetlink 24 #x500
                                  (netlink-octets (vector 2 0 0 0 +transparent-reply-table+ 4 254 2)
                                                  (netlink-integer 0 4)
                                                  (netlink-attribute 4 (netlink-integer (cni-interface-index "lo") 4))))
                  :ready)
              (error (condition)
                (format *error-output* "gr8s: node ports cannot keep client addresses: ~A~%" condition)
                :unavailable))))
    (eq *transparent-relay-state* :ready)))

(defun transparent-reply-rule (add pod-address pod-port client-address client-port protocol)
  "Add (ADD true) or delete the rule sending POD-ADDRESS:POD-PORT's PROTOCOL replies to
CLIENT-ADDRESS:CLIENT-PORT, dotted strings and port numbers, to the reply table."
  (call-rtnetlink (if add 32 33) (if add #x600 0) ; RTM_NEWRULE CREATE|EXCL, or RTM_DELRULE
                  (transparent-reply-rule-message pod-address pod-port client-address client-port protocol)))

(defun transparent-reply-rule-message (pod-address pod-port client-address client-port protocol)
  "The fib rule message matching exactly one relayed flow's replies; see transparent-reply-rule."
  (netlink-octets
                   ;; fib_rule_hdr: AF_INET, dst/src lengths 32, tos, table, reserved, FR_ACT_TO_TBL, flags.
                   (vector 2 32 32 0 +transparent-reply-table+ 0 0 1) (netlink-integer 0 4)
                   (netlink-attribute 1 (ipv4-network-octets client-address)) ; FRA_DST
                   (netlink-attribute 2 (ipv4-network-octets pod-address))    ; FRA_SRC
                   (netlink-attribute 6 (netlink-integer +transparent-reply-priority+ 4)) ; FRA_PRIORITY
                   (netlink-attribute 15 (netlink-integer +transparent-reply-table+ 4))  ; FRA_TABLE
                   (netlink-attribute 22 (vector (if (equal protocol "UDP") 17 6)))       ; FRA_IP_PROTO
                   (netlink-attribute 23 (netlink-octets (netlink-integer pod-port 2) (netlink-integer pod-port 2)))
                   (netlink-attribute 24 (netlink-octets (netlink-integer client-port 2) (netlink-integer client-port 2)))))

;;; A relayed flow the node sends from its own address must not leave from the node
;;; gateway (169.254.1.1), the preferred source of every local Pod route: a Pod's guard
;;; exempts that address from ingress policy, for probes and the node's own traffic, so
;;; a tenant reaching another's Pod through a node port or host port would pass that
;;; Pod's policy unchecked (podster-g4nm.15). Such a flow is sent from the node's own
;;; address instead, which ingress policy decides like any other.

(defun relay-source-address (address)
  "The source a relay's upstream socket to ADDRESS (a dotted string) must bind, as four
octets: NIL when the kernel's choice is no link-local address, else the node's primary
address (its default route's source) or another of its own. Signals when the node has
no such address, rather than relay from the node gateway."
  (flet ((link-local-p (octets) (and (= 169 (aref octets 0)) (= 254 (aref octets 1))))
         (probe (destination)
           ;; A connected UDP socket's name is the source the kernel picks; nothing is sent.
           (ignore-errors
            (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp)))
              (unwind-protect
                   (progn (sb-bsd-sockets:socket-connect socket destination 9)
                          (copy-seq (sb-bsd-sockets:socket-name socket)))
                (ignore-errors (sb-bsd-sockets:socket-close socket)))))))
    (let ((chosen (probe (sb-bsd-sockets:make-inet-address address))))
      (when (and chosen (link-local-p chosen))
        (flet ((usable (octets) (and octets (not (link-local-p octets)) (/= 127 (aref octets 0)) octets)))
          (or (usable (probe #(192 0 2 1)))
              (loop for candidate in (host-ipv4-addresses)
                    thereis (usable (sb-bsd-sockets:make-inet-address candidate)))
              (error "no node address to relay to ~A from but the node gateway" address)))))))

(defun open-relay-upstream (protocol address port &key source)
  "Open a socket to the Pod at ADDRESS:PORT over PROTOCOL (TCP, UDP or SCTP), connected.
With SOURCE, the client's address as four octets, and when the node can, the socket keeps the
client's address as its source. Otherwise it is sent from the node's own address, never the
node gateway's (RELAY-SOURCE-ADDRESS). Returns the socket and a function that releases what
keeping the address took."
  (let* ((udp (equal protocol "UDP"))
         (socket (make-instance 'sb-bsd-sockets:inet-socket :type (if udp :datagram :stream)
                                                            :protocol (host-port-socket-protocol protocol)))
         (release (lambda ()))
         (bound nil))
    (handler-case
        (progn
          (when (and source (not (equal protocol "SCTP")) (ensure-transparent-reply-route))
            (handler-case
                (let ((client (format nil "~{~D~^.~}" (coerce source 'list))))
                  (sb-alien:with-alien ((one sb-alien:int 1))
                    (unless (zerop (%relay-setsockopt (sb-bsd-sockets:socket-file-descriptor socket)
                                                      0 19 (sb-alien:addr one) 4)) ; SOL_IP, IP_TRANSPARENT
                      (error "IP_TRANSPARENT: ~A" (sb-int:strerror (sb-alien:get-errno)))))
                  (sb-bsd-sockets:socket-bind socket source 0)
                  (setf bound t)
                  (let ((local-port (nth-value 1 (sb-bsd-sockets:socket-name socket))))
                    (transparent-reply-rule t address port client local-port protocol)
                    (setf release (lambda ()
                                    (ignore-errors
                                     (transparent-reply-rule nil address port client local-port protocol))))))
              (error (condition)
                ;; This flow goes out from the node's address instead.
                (format *error-output* "gr8s: relay to ~A:~D cannot keep the client address: ~A~%"
                        address port condition)
                (ignore-errors (sb-bsd-sockets:socket-close socket))
                (setf bound nil
                      socket (make-instance 'sb-bsd-sockets:inet-socket :type (if udp :datagram :stream)
                                                                        :protocol (host-port-socket-protocol protocol))))))
          (unless bound
            (let ((node-source (relay-source-address address)))
              (when node-source (sb-bsd-sockets:socket-bind socket node-source 0))))
          (sb-bsd-sockets:socket-connect socket (sb-bsd-sockets:make-inet-address address) port)
          (values socket release))
      (error (condition)
        (funcall release)
        (ignore-errors (sb-bsd-sockets:socket-close socket))
        (error condition)))))

(defun host-port-serve-connection (client address port &optional (protocol "TCP") source)
  "Connect CLIENT to the Pod at ADDRESS:PORT over PROTOCOL, TCP or SCTP, and relay both
directions until both end, keeping the client's SOURCE address when given. An SCTP association
is relayed as a stream: the octets arrive in order, but not divided into the client's messages."
  (let ((server nil) (release (lambda ())))
    (unwind-protect
         (handler-case
             (progn
               (multiple-value-setq (server release) (open-relay-upstream protocol address port :source source))
               (let ((reverse (bt:make-thread (lambda () (host-port-relay server client))
                                              :name "gr8s host port relay")))
                 (host-port-relay client server)
                 (bt:join-thread reverse)))
           (error (condition)
             (format *error-output* "gr8s host port relay to ~A:~D failed: ~A~%" address port condition)))
      (funcall release)
      (when server (ignore-errors (sb-bsd-sockets:socket-close server)))
      (ignore-errors (sb-bsd-sockets:socket-close client)))))

(defun host-port-accept-loop (forwarder)
  "Accept connections for FORWARDER until it stops, sending each to its current target."
  (let* ((listener (host-port-forwarder-listener forwarder))
         (descriptor (sb-bsd-sockets:socket-file-descriptor listener)))
    (loop until (host-port-forwarder-stopping forwarder)
          do (when (sb-sys:wait-until-fd-usable descriptor :input 0.25)
               (let ((client (ignore-errors (sb-bsd-sockets:socket-accept listener))))
                 (when client
                   (let ((peer (ignore-errors (sb-bsd-sockets:socket-peername client))))
                    (multiple-value-bind (target keep-source) (forwarder-target-for forwarder peer)
                     (if target
                         (bt:make-thread (lambda () (host-port-serve-connection client (car target) (cdr target)
                                                                               (host-port-forwarder-protocol forwarder)
                                                                               (and keep-source peer)))
                                         :name "gr8s host port connection")
                         (ignore-errors (sb-bsd-sockets:socket-close client)))))))))))

(defun udp-flow-relay (forwarder flows key upstream &optional (release (lambda ())))
  "Return a client's replies from UPSTREAM through the listener until the flow goes idle,
then RELEASE what keeping the client's address took."
  (let ((buffer (make-array 65535 :element-type '(unsigned-byte 8)))
        (descriptor (sb-bsd-sockets:socket-file-descriptor upstream)))
    (unwind-protect
         (loop until (host-port-forwarder-stopping forwarder)
               do (unless (sb-sys:wait-until-fd-usable descriptor :input +udp-relay-idle-seconds+)
                    (return))
                  ;; An ICMP rejection from the Pod surfaces here; the client just times out.
                  (multiple-value-bind (data length) (ignore-errors (sb-bsd-sockets:socket-receive upstream buffer nil))
                    (declare (ignore data))
                    (when (and length (plusp length))
                      (ignore-errors
                       (sb-bsd-sockets:socket-send (host-port-forwarder-listener forwarder) buffer length
                                                   :address (list (car key) (cdr key)))))))
      (bt:with-lock-held ((car flows)) (remhash key (cdr flows)))
      (funcall release)
      (ignore-errors (sb-bsd-sockets:socket-close upstream)))))

(defun udp-flow-socket (forwarder flows key)
  "Return the relay socket of the client flow KEY, opening one to the current target if needed."
  (bt:with-lock-held ((car flows))
    (or (gethash key (cdr flows))
        (multiple-value-bind (target keep-source) (forwarder-target-for forwarder (car key))
          (when target
            (handler-case
                (multiple-value-bind (upstream release)
                    (open-relay-upstream "UDP" (car target) (cdr target) :source (and keep-source (car key)))
                  (setf (sb-bsd-sockets:non-blocking-mode upstream) t)
                  (setf (gethash key (cdr flows)) upstream)
                  (bt:make-thread (lambda () (udp-flow-relay forwarder flows key upstream release))
                                  :name "gr8s UDP port flow")
                  upstream)
              (error (condition)
                (format *error-output* "gr8s UDP relay to ~A:~D failed: ~A~%" (car target) (cdr target) condition)
                nil)))))))

(defun udp-port-receive-loop (forwarder)
  "Relay each datagram to its client's flow until FORWARDER stops."
  (let* ((listener (host-port-forwarder-listener forwarder))
         (descriptor (sb-bsd-sockets:socket-file-descriptor listener))
         (buffer (make-array 65535 :element-type '(unsigned-byte 8)))
         (flows (cons (bt:make-lock "gr8s UDP port flows") (make-hash-table :test #'equalp))))
    (loop until (host-port-forwarder-stopping forwarder)
          do (when (sb-sys:wait-until-fd-usable descriptor :input 0.25)
               (multiple-value-bind (data length address port)
                   (ignore-errors (sb-bsd-sockets:socket-receive listener buffer nil))
                 (declare (ignore data))
                 (when (and length address)
                   (let ((upstream (udp-flow-socket forwarder flows (cons address port))))
                     (when upstream
                       (ignore-errors (sb-bsd-sockets:socket-send upstream buffer length))))))))))

(defun start-host-port-forwarder (ip port target &optional (protocol "TCP"))
  "Listen on IP:PORT/PROTOCOL, or every address when IP is unset, relaying to TARGET."
  (let* ((udp (equal protocol "UDP"))
         (listener (make-instance 'sb-bsd-sockets:inet-socket :type (if udp :datagram :stream)
                                                              :protocol (host-port-socket-protocol protocol))))
    (handler-case
        (progn
          (setf (sb-bsd-sockets:sockopt-reuse-address listener) t
                (sb-bsd-sockets:non-blocking-mode listener) t)
          (sb-bsd-sockets:socket-bind listener
                                      (sb-bsd-sockets:make-inet-address (if (member ip '(nil "") :test #'equal) "0.0.0.0" ip))
                                      port)
          (unless udp (sb-bsd-sockets:socket-listen listener 128)))
      (error (condition)
        (ignore-errors (sb-bsd-sockets:socket-close listener))
        (error condition)))
    (let ((forwarder (make-host-port-forwarder :listener listener :target target :protocol protocol)))
      (setf (host-port-forwarder-thread forwarder)
            (bt:make-thread (lambda () (if udp (udp-port-receive-loop forwarder) (host-port-accept-loop forwarder)))
                            :name "gr8s host port listener"))
      forwarder)))

(defun stop-host-port-forwarder (forwarder)
  "Stop listening. Established connections carry on until they finish."
  (setf (host-port-forwarder-stopping forwarder) t)
  (ignore-errors (bt:join-thread (host-port-forwarder-thread forwarder)))
  (ignore-errors (sb-bsd-sockets:socket-close (host-port-forwarder-listener forwarder))))

(defun desired-host-port-targets (store &key node-name)
  "Map (protocol ip . port) to (pod-address . container-port) for STORE's addressed,
undeleted Pods.  Status is read through the desired-state seam, so STORE may be a
foreign cluster's view; with NODE-NAME, only Pods scheduled on that node are
served -- a foreign view lists the whole cluster, where the control-plane store
carries only this node's Pods."
  (let ((targets (make-hash-table :test #'equal)))
    (dolist (pod (list-pods store) targets)
      (let* ((status (gr8s.store:pod-reported-status store pod))
             (address (and status (gethash "podIP" status))))
        ;; A hostNetwork Pod binds its host ports itself.
        (when (and (stringp address) (plusp (length address)) (not (deletion-requested-p pod))
                   (not (pod-host-network-p pod))
                   (or (null node-name) (equal node-name (pod-node-name pod)))
                   (not (terminal-pod-phase-p (gethash "phase" status ""))))
          (loop for container across (gethash "containers" (gethash "spec" (pod-to-object pod)) #())
                do (loop for port across (gethash "ports" container #())
                         for host-port = (gethash "hostPort" port)
                         for protocol = (gethash "protocol" port "TCP")
                         do (when (and (integerp host-port) (plusp host-port)
                                       (member protocol '("TCP" "UDP" "SCTP") :test #'equal))
                              (setf (gethash (list* protocol (gethash "hostIP" port "") host-port) targets)
                                    (cons address (gethash "containerPort" port)))))))))))

(defun converge-port-forwarders (forwarders targets)
  "Make the FORWARDERS table match TARGETS, keyed by (protocol ip . port). A port the host already uses is reported and retried."
  (progn
    (loop for key being the hash-keys of forwarders using (hash-value forwarder)
          unless (gethash key targets)
            collect key into gone and do (stop-host-port-forwarder forwarder)
          finally (dolist (key gone) (remhash key forwarders)))
    (maphash (lambda (key target)
               (let ((forwarder (gethash key forwarders)))
                 (if forwarder
                     (setf (host-port-forwarder-target forwarder) target)
                     (handler-case
                         (setf (gethash key forwarders)
                               (start-host-port-forwarder (cadr key) (cddr key) target (car key)))
                       (error (condition)
                         (format *error-output* "gr8s ~A port ~A:~D is unavailable: ~A~%"
                                 (car key) (cadr key) (cddr key) condition))))))
             targets)))

(defun host-ipv4-addresses ()
  "This host's IPv4 addresses, from an rtnetlink address dump, or NIL when that fails."
  (ignore-errors
   (remove-duplicates
    (loop for message in (call-rtnetlink 22 #x300 (netlink-octets #(2 0 0 0) (netlink-integer 0 4)))
          when (and (>= (length message) 24) (= 20 (netlink-read-integer message 4 2)) (= 2 (aref message 16)))
            append (let* ((attributes (netlink-attributes message 24))
                          (bytes (or (gethash 2 attributes) (gethash 1 attributes))))
                     (when (= 4 (length bytes)) (list (format nil "~{~D~^.~}" (coerce bytes 'list))))))
    :test #'equal)))

(defun bind-udp-ports-per-address (targets &optional (addresses (host-ipv4-addresses)))
  "Replace each wildcard UDP key (\"UDP\" \"\" . port) in TARGETS with one per host address.
A UDP listener on 0.0.0.0 answers from whatever address the route back picks (towards a Pod, the
node gateway's), and a client that sent to the node's address drops that reply; one bound to each
address answers from the address the client used. Without addresses TARGETS is unchanged."
  (when addresses
    (loop for key in (loop for key being the hash-keys of targets
                           when (and (equal "UDP" (car key)) (equal "" (cadr key))) collect key)
          for target = (gethash key targets)
          do (remhash key targets)
             (dolist (address addresses)
               (setf (gethash (list* "UDP" address (cddr key)) targets) target))))
  targets)

(defun converge-host-port-forwarders (forwarders store &key node-name)
  "Make the FORWARDERS table match the host ports of STORE's Pods.  With
NODE-NAME, only Pods scheduled on that node, for the foreign-cluster agent."
  (converge-port-forwarders forwarders
                            (bind-udp-ports-per-address
                             (desired-host-port-targets store :node-name node-name))))

;;; Service node ports

(defun host-local-address-p (address)
  "True when ADDRESS (four octets) is one of this host's own, which only a local socket can bind."
  (or (= 127 (aref address 0))
      (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp)))
        (unwind-protect
             (handler-case (progn (sb-bsd-sockets:socket-bind socket address 0) t)
               (error () nil))
          (ignore-errors (sb-bsd-sockets:socket-close socket))))))

(defun make-node-port-target (backends affinity-timeout &key local-origin local-addresses keep-source)
  "Return a chooser spreading clients over (address . port) BACKENDS.
A client on this node itself, at one of LOCAL-ADDRESSES (dotted Pod addresses) or one of the
host's own addresses, is spread over LOCAL-ORIGIN instead when that is given, as kube-proxy
short-circuits node-local traffic to an externalTrafficPolicy Local node port. A nonnil
AFFINITY-TIMEOUT holds each client address on one backend while it stays active and still serves.
The chooser returns the backend and, with KEEP-SOURCE, whether the relay should keep this
client's address: true for a client elsewhere, as kube-proxy keeps it for a Local policy."
  (let ((clients (make-hash-table :test #'equalp)) (lock (bt:make-lock "gr8s node port affinity"))
        (locality (make-hash-table :test #'equalp)))
    (flet ((local-client-p (client)
             (and client
                  (bt:with-lock-held (lock)
                    (multiple-value-bind (known present) (gethash client locality)
                      (if present known
                          (setf (gethash client locality)
                                (or (and (member (format nil "~{~D~^.~}" (coerce client 'list)) local-addresses
                                                 :test #'equal)
                                         t)
                                    (host-local-address-p client)))))))))
      (lambda (client)
        (let* ((local (and (or local-origin keep-source) (local-client-p client)))
               (candidates (if (and local local-origin) local-origin backends)))
          (when candidates
            (flet ((any-backend () (nth (random (length candidates)) candidates)))
              (values
               (if (and affinity-timeout client)
                   (bt:with-lock-held (lock)
                     (let* ((now (get-universal-time))
                            (held (gethash client clients))
                            (backend (if (and held (<= (- now (cdr held)) affinity-timeout)
                                              (member (car held) candidates :test #'equal))
                                         (car held)
                                         (any-backend))))
                       (setf (gethash client clients) (cons backend now))
                       backend))
                   (any-backend))
               (and keep-source client (not local) t)))))))))

(defun node-local-pod-addresses (store)
  "The addresses of the Pods this node runs, whose traffic to a node port is node-local."
  (let ((addresses nil))
    (dolist (pod (list-pods store) addresses)
      (let* ((status (with-store-lock (store) (gethash (pod-uid pod) (pod-store-pod-observed-statuses store))))
             (address (and status (gethash "podIP" status))))
        (when (and (stringp address) (plusp (length address)))
          (pushnew address addresses :test #'equal))))))

(defun desired-node-port-targets (store &key node-name node-address)
  "Map (protocol address . port) to each Service relay plan. NodePorts bind every
address; unclassed LoadBalancer Services additionally bind NODE-ADDRESS at their Service port.
(external local-origin affinity-timeout keep-source), where EXTERNAL are the backends for clients
elsewhere, which externalTrafficPolicy governs, LOCAL-ORIGIN those for this node's own clients, and
KEEP-SOURCE whether the policy is Local, which keeps an outside client's address.
With neither there is no listener, so a client is refused exactly as at a ClusterIP."
  (let* ((targets (make-hash-table :test #'equal))
         (zone (service-node-zone store node-name))
         (services (list-core-resources store "services"))
         (load-balancer-owners (service-load-balancer-port-owners services)))
    (dolist (service services targets)
      (when (service-proxied-p service)
        (loop for port across (gethash "ports" (gethash "spec" service) #())
              for node-port = (gethash "nodePort" port)
              for protocol = (gethash "protocol" port "TCP")
              do (when (member protocol '("TCP" "UDP" "SCTP") :test #'equal)
                   (multiple-value-bind (internal external local-origin)
                       (service-port-backends store service port :node-name node-name :zone zone)
                     (declare (ignore internal))
                     (flet ((ordered (endpoints)
                              (sort (mapcar (lambda (endpoint) (cons (first endpoint) (second endpoint))) endpoints)
                                    #'string< :key #'prin1-to-string)))
                       (let ((external (ordered external)) (local-origin (ordered local-origin)))
                         (when (or external local-origin)
                           (let* ((spec (gethash "spec" service))
                                  (plan (list external local-origin (service-affinity-timeout service)
                                              (equal "Local" (gethash "externalTrafficPolicy" spec)))))
                             (when (integerp node-port)
                               (setf (gethash (list* protocol "" node-port) targets) plan))
                             (when (and (stringp node-address) (plusp (length node-address))
                                        (equal "LoadBalancer" (gethash "type" spec))
                                        (gethash (service-load-balancer-identity service)
                                                 load-balancer-owners))
                               (setf (gethash (list* protocol node-address (gethash "port" port)) targets)
                                     plan)))))))))))))

(defun converge-node-port-forwarders (forwarders store &key node-name node-address)
  "Relay STORE's Service node ports, replacing a chooser only when its Service's plan changes,
so a client's affinity survives unrelated changes."
  (let ((plans (bind-udp-ports-per-address
                (desired-node-port-targets store :node-name node-name :node-address node-address)))
        (targets (make-hash-table :test #'equal))
        (local-addresses (node-local-pod-addresses store)))
    (maphash (lambda (key plan)
               (let* ((forwarder (gethash key forwarders))
                      (current (and forwarder (host-port-forwarder-target forwarder)))
                      (identity (list plan local-addresses)))
                 (setf (gethash key targets)
                       (if (and (consp current) (equal (car current) identity))
                           current
                           (destructuring-bind (external local-origin timeout keep-source) plan
                             (cons identity
                                   (make-node-port-target external timeout
                                                          :local-origin local-origin
                                                          :local-addresses local-addresses
                                                          :keep-source keep-source)))))))
             plans)
    (converge-port-forwarders forwarders targets)))

;;; Health check node ports

(defstruct health-check-server
  "A healthCheckNodePort listener answering, as kube-proxy does, whether this node has ready
endpoints for one externalTrafficPolicy Local LoadBalancer Service."
  listener thread (stopping nil) (namespace "") (name "") (count 0)
  ;; When set, a function of the request's path returning the response octets, which
  ;; answers instead of the Service's count (the node-wide proxy health server).
  respond)

(defun health-check-response (namespace name count)
  "The HTTP response kube-proxy's service health server writes for a Service with COUNT local ready endpoints."
  (let ((body (format nil "{~%	\"service\": {~%		\"namespace\": ~S,~%		\"name\": ~S~%	},~%	\"localEndpoints\": ~D,~%	\"serviceProxyHealthy\": true~%}"
                      namespace name count)))
    (trivial-utf-8:string-to-utf-8-bytes
     (format nil "HTTP/1.1 ~A~C~CContent-Type: application/json~C~CX-Content-Type-Options: nosniff~C~CX-Load-Balancing-Endpoint-Weight: ~D~C~CContent-Length: ~D~C~CConnection: close~C~C~C~C~A"
             (if (plusp count) "200 OK" "503 Service Unavailable") #\Return #\Newline #\Return #\Newline
             #\Return #\Newline count #\Return #\Newline
             (length (trivial-utf-8:string-to-utf-8-bytes body)) #\Return #\Newline #\Return #\Newline
             #\Return #\Newline body))))

(defun health-check-serve-connection (server client)
  "Read one request head from CLIENT, answer it from SERVER's current count and close."
  (unwind-protect
       (handler-case
           (let ((buffer (make-array 4096 :element-type '(unsigned-byte 8))) (seen 0)
                 (descriptor (sb-bsd-sockets:socket-file-descriptor client)))
             ;; The answer doesn't depend on the request, but a client expects it read first.
             (loop while (and (< seen (length buffer)) (sb-sys:wait-until-fd-usable descriptor :input 5))
                   do (multiple-value-bind (data length)
                          (sb-bsd-sockets:socket-receive client buffer (- (length buffer) seen))
                        (declare (ignore data))
                        (when (or (null length) (zerop length)) (return))
                        (incf seen length)
                        (when (search #(13 10 13 10) buffer :end2 seen) (return))))
             (let ((response (if (health-check-server-respond server)
                                 (funcall (health-check-server-respond server)
                                          (http-request-path (subseq buffer 0 seen)))
                                 (health-check-response (health-check-server-namespace server)
                                                        (health-check-server-name server)
                                                        (health-check-server-count server))))
                   (sent 0))
               (loop while (< sent (length response))
                     do (incf sent (sb-bsd-sockets:socket-send client (subseq response sent) (- (length response) sent))))))
         (error () nil))
    (ignore-errors (sb-bsd-sockets:socket-close client))))

(defun http-request-path (octets)
  "The path of the HTTP request whose head is OCTETS, without its query, or \"/\"."
  (let* ((head (map 'string #'code-char octets))
         (line (subseq head 0 (or (position #\Return head) (length head))))
         (parts (uiop:split-string line :separator " "))
         (target (or (second parts) "/")))
    (subseq target 0 (or (position #\? target) (length target)))))

;;; Node-wide proxy health (KEP-3836): kube-proxy's healthz server, by default on port
;;; 10256. /healthz is 503 while the node is being taken out of service, which external
;;; load balancers check to stop sending it traffic; /livez says only whether the proxy runs.

(defparameter *proxy-healthz-port* 10256
  "Where the node-wide proxy health server listens, as kube-proxy's healthzBindAddress.")

(defvar *proxy-last-updated* nil
  "When the node last applied its desired Service state, or NIL before it first has.")

(defvar *node-proxy-eligible* t
  "NIL while the control plane says this node is being removed (tainted ToBeDeletedByClusterAutoscaler).")

(defun proxy-health-time (universal-time)
  "UNIVERSAL-TIME as Go prints a UTC time.Time, as kube-proxy's response quotes it."
  (multiple-value-bind (second minute hour day month year) (decode-universal-time universal-time 0)
    (format nil "~4,'0D-~2,'0D-~2,'0D ~2,'0D:~2,'0D:~2,'0D +0000 UTC" year month day hour minute second)))

(defun proxy-health-response (path &key (now (get-universal-time)))
  "kube-proxy's answer to PATH: /healthz healthy only while the proxy has synced and the node
is eligible, /livez while the proxy has synced, anything else 404."
  (let* ((updated *proxy-last-updated*)
         (synced (not (null updated)))
         (livez (equal path "/livez")))
    (flet ((reply (status body &optional (type "application/json"))
             (trivial-utf-8:string-to-utf-8-bytes
              (format nil "HTTP/1.1 ~A~C~CContent-Type: ~A~C~CX-Content-Type-Options: nosniff~C~CContent-Length: ~D~C~CConnection: close~C~C~C~C~A"
                      status #\Return #\Newline type #\Return #\Newline #\Return #\Newline
                      (length (trivial-utf-8:string-to-utf-8-bytes body)) #\Return #\Newline
                      #\Return #\Newline #\Return #\Newline body))))
      (cond
        ((not (member path '("/healthz" "/livez") :test #'equal))
         (reply "404 Not Found" (format nil "404 page not found~%") "text/plain; charset=utf-8"))
        (t
         (let* ((healthy (and synced (or livez *node-proxy-eligible*)))
                ;; As kube-proxy: a healthy answer gives the current time as lastUpdated.
                (last (proxy-health-time (if (or healthy (null updated)) now updated)))
                (current (proxy-health-time now)))
           (reply (if healthy "200 OK" "503 Service Unavailable")
                  (if livez
                      (format nil "{\"lastUpdated\": ~S,\"currentTime\": ~S}" last current)
                      (format nil "{\"lastUpdated\": ~S,\"currentTime\": ~S, \"nodeEligible\": ~:[false~;true~]}"
                              last current *node-proxy-eligible*)))))))))

(defun start-proxy-health-server (&optional (port *proxy-healthz-port*))
  "Serve kube-proxy's node-wide /healthz and /livez on PORT, or return NIL, saying why, when
it can't listen there."
  (handler-case (start-health-check-server port :respond #'proxy-health-response)
    (error (condition)
      (format *error-output* "gr8s proxy health server on port ~D is off: ~A~%" port condition)
      nil)))

(defun start-health-check-server (port &key respond)
  "Listen for health checks on every address at PORT, answered by RESPOND, a function of the
request path, when given."
  (let ((listener (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (handler-case
        (progn
          (setf (sb-bsd-sockets:sockopt-reuse-address listener) t
                (sb-bsd-sockets:non-blocking-mode listener) t)
          (sb-bsd-sockets:socket-bind listener #(0 0 0 0) port)
          (sb-bsd-sockets:socket-listen listener 64))
      (error (condition)
        (ignore-errors (sb-bsd-sockets:socket-close listener))
        (error condition)))
    (let ((server (make-health-check-server :listener listener :respond respond)))
      (setf (health-check-server-thread server)
            (bt:make-thread
             (lambda ()
               (let ((descriptor (sb-bsd-sockets:socket-file-descriptor listener)))
                 (loop until (health-check-server-stopping server)
                       do (when (sb-sys:wait-until-fd-usable descriptor :input 0.25)
                            (let ((client (ignore-errors (sb-bsd-sockets:socket-accept listener))))
                              (when client
                                (setf (sb-bsd-sockets:non-blocking-mode client) nil)
                                (bt:make-thread (lambda () (health-check-serve-connection server client))
                                                :name "gr8s health check connection")))))))
             :name "gr8s health check listener"))
      server)))

(defun stop-health-check-server (server)
  "Stop answering health checks on SERVER's port."
  (setf (health-check-server-stopping server) t)
  (ignore-errors (bt:join-thread (health-check-server-thread server)))
  (ignore-errors (sb-bsd-sockets:socket-close (health-check-server-listener server))))

(defun desired-health-checks (store &key node-name)
  "Map each healthCheckNodePort in STORE to (namespace name local-ready-count) for its Service."
  (let ((checks (make-hash-table)))
    (dolist (service (list-core-resources store "services") checks)
      (let* ((spec (gethash "spec" service)) (metadata (gethash "metadata" service))
             (port (gethash "healthCheckNodePort" spec)))
        (when (and (integerp port) (service-proxied-p service))
          (let ((addresses nil))
            (loop for service-port across (gethash "ports" spec #())
                  do (dolist (record (service-slice-endpoint-records store service service-port :proxy t))
                       (when (and (getf record :ready) node-name (equal node-name (getf record :node)))
                         (pushnew (getf record :address) addresses :test #'equal))))
            (setf (gethash port checks)
                  (list (gethash "namespace" metadata) (gethash "name" metadata) (length addresses)))))))))

(defun converge-health-check-servers (servers store &key node-name)
  "Make the SERVERS table, keyed by port, answer for STORE's healthCheckNodePorts."
  (let ((checks (desired-health-checks store :node-name node-name)))
    (loop for port being the hash-keys of servers using (hash-value server)
          unless (gethash port checks)
            collect port into gone and do (stop-health-check-server server)
          finally (dolist (port gone) (remhash port servers)))
    (maphash (lambda (port check)
               (let ((server (or (gethash port servers)
                                 (handler-case (setf (gethash port servers) (start-health-check-server port))
                                   (error (condition)
                                     (format *error-output* "gr8s health check node port ~D is unavailable: ~A~%"
                                             port condition)
                                     nil)))))
                 (when server
                   (destructuring-bind (namespace name count) check
                     (setf (health-check-server-namespace server) namespace
                           (health-check-server-name server) name
                           (health-check-server-count server) count)))))
             checks)))

(defun stop-health-check-servers (servers)
  "Stop every health check server in the SERVERS table."
  (maphash (lambda (port server) (declare (ignore port)) (stop-health-check-server server)) servers)
  (clrhash servers))

(defun stop-host-port-forwarders (forwarders)
  "Stop every forwarder in the FORWARDERS table."
  (maphash (lambda (key forwarder) (declare (ignore key)) (stop-host-port-forwarder forwarder)) forwarders)
  (clrhash forwarders))
