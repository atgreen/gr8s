;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Converge desired ClusterIP Service state into the socket load balancer's
;;;; BPF maps.  Each reconcile computes the full desired table from the live
;;;; Services and their backends (service-port-backends, which reads
;;;; EndpointSlices as kube-proxy does: traffic policies, terminating fallback
;;;; and topology hints), diffs it against what was last applied, and writes
;;;; only when something changed.  Backends are packed into consecutive slots in
;;;; a deterministic order so the plan is stable across ticks.
;;;;
;;;; The plan computation is pure (no kernel, no store coupling), and every map
;;;; operation is injected, so convergence is tested without privileges.

(in-package #:gr8s.controllers)

(defun service-proxied-p (service)
  "True unless SERVICE carries a label telling kube-proxy to leave it alone: a
service-proxy-name, which names another proxy, or headless."
  (let ((labels (gethash "labels" (gethash "metadata" service))))
    (not (and (hash-table-p labels)
              (or (nth-value 1 (gethash "service.kubernetes.io/service-proxy-name" labels))
                  (nth-value 1 (gethash "service.kubernetes.io/headless" labels)))))))

(defun service-lb-eligible-p (service)
  "True for a Service the socket LB should load-balance: a selector/endpoint
ClusterIP Service with a real virtual address.  ExternalName, headless (None),
and Services labelled for another proxy are excluded.  The API Service is
translated from 10.96.0.1:443 to the host API listener like every other Service."
  (let ((address (gethash "clusterIP" (gethash "spec" service))))
    (and (not (service-external-name-p service))
         (service-proxied-p service)
         (stringp address)
         (not (equal address "None")))))

(defun service-cluster-addresses (service)
  "Return every real ClusterIP of SERVICE in API order, including both families."
  (let* ((spec (gethash "spec" service))
         (addresses (gethash "clusterIPs" spec)))
    (if (and (vectorp addresses) (plusp (length addresses)))
        (coerce addresses 'list)
        (list (gethash "clusterIP" spec)))))

(defun service-address-family-key (address)
  "Return :IPV4 or :IPV6 for ADDRESS."
  (if (find #\: address) :ipv6 :ipv4))

(defun service-address-family-matches-p (left right)
  "True when LEFT and RIGHT are addresses from the same IP family."
  (eq (service-address-family-key left) (service-address-family-key right)))

(defun service-external-addresses (service)
  "The addresses besides the ClusterIP that SERVICE answers on: its externalIPs and the
load balancer ingress addresses, except ones whose ipMode Proxy says the balancer proxies itself."
  (let* ((spec (gethash "spec" service))
         (status (gethash "status" service))
         (balancer (and (hash-table-p status) (gethash "loadBalancer" status)))
         (ingress (and (hash-table-p balancer) (gethash "ingress" balancer))))
    (remove-duplicates
     (remove-if-not
      (lambda (address)
        (and (stringp address)
             (ignore-errors (network-address-wire-values address) t)))
      (append (coerce (gethash "externalIPs" spec #()) 'list)
              (when (vectorp ingress)
                (loop for entry across ingress
                      when (and (hash-table-p entry) (not (equal "Proxy" (gethash "ipMode" entry))))
                        collect (gethash "ip" entry)))))
     :test #'equal :from-end t)))

(defun service-load-balancer-ingress (store)
  "Return the ready node addresses published by the embedded ServiceLB controller, leaving out nodes
labelled node.kubernetes.io/exclude-from-external-load-balancers."
  (coerce
   (loop for node in (list-nodes store)
         ;; The in-process local agent deliberately has no configured
         ;; underlay address. NODE-REPORTED-ADDRESS is also what the Node API
         ;; publishes as InternalIP, discovering the host's primary address
         ;; for that local-node case.
         for address = (node-reported-address node)
         when (and (node-record-runtime-ready-p node)
                   (stringp address) (plusp (length address))
                   ;; As upstream's service controller (KEP-1143): a node carrying this label,
                   ;; whatever its value, is left out of load balancers.
                   (not (and (hash-table-p (gr8s.model:node-record-labels node))
                             (nth-value 1 (gethash "node.kubernetes.io/exclude-from-external-load-balancers"
                                                   (gr8s.model:node-record-labels node))))))
           collect (core-object "ip" address "ipMode" "Proxy"))
   'vector))

(defun gr8s-load-balancer-service-p (service)
  "True when the embedded controller, rather than a named external controller, owns SERVICE."
  (let ((spec (gethash "spec" service)))
    (and (equal "LoadBalancer" (gethash "type" spec))
         (member (gethash "loadBalancerClass" spec) '(nil "") :test #'equal))))

(defun service-load-balancer-identity (service)
  "Return SERVICE's stable namespace/name identity."
  (let ((metadata (gethash "metadata" service)))
    (format nil "~A/~A" (gethash "namespace" metadata "default")
            (gethash "name" metadata))))

(defun service-load-balancer-listener-keys (service)
  "Return the protocol/Service-port listeners SERVICE needs on every advertised node."
  (remove-duplicates
   (loop for port across (json-array (gethash "ports" (gethash "spec" service) #()))
         collect (cons (gethash "protocol" port "TCP") (gethash "port" port)))
   :test #'equal))

(defun service-load-balancer-port-owners (services)
  "Return the identities of unclassed LoadBalancer SERVICES that own all their node listeners.
Ownership is deterministic by namespace/name. A Service with any colliding port
gets no listener or advertised ingress, matching an unschedulable Klipper
ServiceLB Pod instead of silently routing the shared port to an arbitrary Service."
  (let ((claimed (make-hash-table :test #'equal))
        (owners (make-hash-table :test #'equal)))
    (dolist (service (stable-sort (remove-if-not #'gr8s-load-balancer-service-p
                                                  (copy-list services))
                                  #'string< :key #'service-load-balancer-identity)
             owners)
      (let ((keys (service-load-balancer-listener-keys service)))
        (unless (some (lambda (key) (gethash key claimed)) keys)
          (setf (gethash (service-load-balancer-identity service) owners) t)
          (dolist (key keys)
            (setf (gethash key claimed) t)))))))

(defun reconcile-service-load-balancer-status (store)
  "Publish ready node addresses for every unclassed LoadBalancer Service.
Services naming another loadBalancerClass remain entirely under that controller's ownership."
  (let* ((services (list-core-resources store "services"))
         (owners (service-load-balancer-port-owners services))
         (ingress (service-load-balancer-ingress store)))
    (dolist (service services)
      (when (gr8s-load-balancer-service-p service)
        (let* ((metadata (gethash "metadata" service))
               (namespace (gethash "namespace" metadata))
               (name (gethash "name" metadata))
               (desired (core-object "loadBalancer"
                                     (if (and (gethash (service-load-balancer-identity service) owners)
                                              (plusp (length ingress)))
                                         (core-object "ingress" ingress)
                                         (core-object)))))
          (unless (core-json-equal-p desired (gethash "status" service (core-object)))
            (let ((*networking-status-write* t))
              (update-core-resource
               store "services" namespace name
               (lambda (current)
                 (when (equal (gethash "uid" metadata)
                              (gethash "uid" (gethash "metadata" current)))
                   (setf (gethash "status" current) (copy-core-object desired)))
                 current))))))))
  nil)

(defun service-affinity-timeout (service)
  "Return the seconds a ClientIP-affinity SERVICE keeps a client on one backend, or NIL."
  (let ((spec (gethash "spec" service)))
    (when (equal "ClientIP" (gethash "sessionAffinity" spec))
      (let* ((config (gethash "sessionAffinityConfig" spec))
             (client (and (hash-table-p config) (gethash "clientIP" config))))
        (or (and (hash-table-p client) (gethash "timeoutSeconds" client)) 10800)))))

(defun service-lb-node-addresses (store)
  "Every node's InternalIP plus loopback, as dotted address strings. A NodePort is
reachable on any node's address, so a local-origin connect to one of these at a
Service's nodePort is steered by the connect4 hook. Non-vector address lists (a
JSON null parsed as a symbol) are skipped."
  (let ((addresses nil))
    (dolist (node (list-core-resources store "nodes"))
      (let ((status (gethash "status" node)))
        (when (hash-table-p status)
          (let ((entries (gethash "addresses" status)))
            (when (vectorp entries)
              (loop for entry across entries
                    when (and (hash-table-p entry)
                              (equal "InternalIP" (gethash "type" entry))
                              (stringp (gethash "address" entry)))
                      do (pushnew (gethash "address" entry) addresses :test #'equal)))))))
    (pushnew "127.0.0.1" addresses :test #'equal)
    (nreverse addresses)))

(defun service-lb-plan (services endpoints-of &optional host-port-targets node-addresses)
  "Pack SERVICES into load-balancer map entries.
ENDPOINTS-OF is a function of (service port-object) returning two lists of (address
target-port) pairs: the backends for the ClusterIP, and those for the Service's
external IPs and load balancer addresses, which only this node's own clients reach
through the socket hook; and, as a third value, true when the port has no endpoints
anywhere, so connections to it are refused rather than left to time out.  Returns four values: the service entries (VIP key . value
conses), the backend entries (slot key . value conses), the total slot count, and the
affinity index entries (index key . offset conses).
Backends occupy consecutive slots from 0, assigned in a deterministic Service/port
order; a port's external addresses share its ClusterIP's slots when the backends match."
  (let ((service-entries nil) (backend-entries nil) (index-entries nil) (slot 0))
    (dolist (service (stable-sort (remove-if-not #'service-lb-eligible-p (copy-list services))
                                  #'string< :key (lambda (s) (gethash "clusterIP" (gethash "spec" s)))))
      (let ((addresses (service-cluster-addresses service))
            (external-addresses (service-external-addresses service))
            (timeout (service-affinity-timeout service)))
        (loop for port across (json-array (gethash "ports" (gethash "spec" service)))
              for number = (gethash "port" port)
              for protocol = (gethash "protocol" port "TCP")
              do (multiple-value-bind (internal external none) (funcall endpoints-of service port)
                   (flet ((ordered (endpoints)
                            ;; Sorted so a client's backend offset means the same thing on every plan.
                            (sort (mapcar (lambda (endpoint) (cons (first endpoint) (second endpoint))) endpoints)
                                  #'string< :key #'prin1-to-string)))
                     (let ((placed nil)
                           (node-port (gethash "nodePort" port)))
                       (flet ((place (vip port-number backends)
                                (let ((shared (assoc backends placed :test #'equal)))
                                  (multiple-value-bind (vip-key service-value packed indexed)
                                      (service-lb-entries vip port-number (if shared (cdr shared) slot) backends
                                                          :protocol protocol :affinity-timeout timeout
                                                          :refuse none)
                                    (push (cons vip-key service-value) service-entries)
                                    (dolist (entry indexed) (push entry index-entries))
                                    (unless shared
                                      (push (cons backends slot) placed)
                                      (dolist (entry packed) (push entry backend-entries))
                                      (incf slot (length backends))))))
                              (external-family (vip)
                                (ordered
                                 (remove-if-not
                                  (lambda (endpoint)
                                    (service-address-family-matches-p vip (first endpoint)))
                                  external))))
                         (dolist (address addresses)
                           (let ((family-backends
                                   (remove-if-not
                                    (lambda (endpoint)
                                      (service-address-family-matches-p address (first endpoint)))
                                    internal)))
                             (place address number (ordered family-backends))))
                         (dolist (vip external-addresses)
                           (place vip number (external-family vip)))
                         ;; A NodePort is reachable on every node's address, from
                         ;; this node's host and Pods, so the connect4 hook steers
                         ;; a local-origin connect to <nodeIP>:<nodePort> to a
                         ;; backend. It uses the external (local-origin) backend
                         ;; set, so externalTrafficPolicy and affinity carry over;
                         ;; off-node packet ingress to the NodePort is unaffected.
                         (when (and (integerp node-port) (plusp node-port))
                           (dolist (node-ip node-addresses)
                             (place node-ip node-port (external-family node-ip)))))))))))
    ;; Pod hostPorts become single-backend VIPs keyed on the host address, so the
    ;; connect4 hook rewrites a host- or Pod-origin connect to hostIP:hostPort
    ;; straight to the Pod. This is the node-local hostPort path (a socket hook is
    ;; unreachable by off-node packets); HOST-PORT-TARGETS is an alist of
    ;; ((protocol hostIP . hostPort) . (podIP . containerPort)), each with a
    ;; concrete hostIP (a wildcard "" is left to the userspace forwarder).
    (dolist (target (sort (copy-list host-port-targets) #'string<
                          :key (lambda (e) (format nil "~A|~A|~A"
                                                   (first (car e)) (second (car e)) (cddr (car e))))))
      (destructuring-bind ((protocol hostip . hostport) podip . container-port) target
        (when (and (stringp hostip) (plusp (length hostip))
                   (integerp hostport) (integerp container-port))
          (multiple-value-bind (vip-key service-value packed indexed)
              (service-lb-entries hostip hostport slot (list (cons podip container-port))
                                  :protocol protocol)
            (push (cons vip-key service-value) service-entries)
            (dolist (entry indexed) (push entry index-entries))
            (dolist (entry packed) (push entry backend-entries))
            (incf slot)))))
    (values (nreverse service-entries) (nreverse backend-entries) slot (nreverse index-entries))))

(defun service-risk-raw-backends (store service port)
  "Return every advertised backend, including unready and topology-filtered ones.
An inverse request may arrive while an old Service flow is still live, so the
risk inventory must not inherit this node's backend-selection filters."
  (multiple-value-bind (records found)
      (service-slice-endpoint-records store service port :proxy t)
    (if found
        (loop for record in records
              collect (list (getf record :address) (getf record :port)))
        (service-pod-endpoints store service port))))

(defun service-risk-key< (left right)
  (loop for a across left for b across right
        when (/= a b) do (return (< a b))
        finally (return nil)))

(defun service-risk-keys (services raw-backends-of)
  "Project all IPv4 TCP/UDP backend tuples advertised by SERVICES.
Deduplicate across VIPs and keep iteration deterministic for reconciliation."
  (sort
   (remove-duplicates
    (loop for service in services when (service-lb-eligible-p service)
          append (loop for port across (json-array (gethash "ports" (gethash "spec" service) #()))
                       for protocol = (gethash "protocol" port "TCP")
                       when (member protocol '("TCP" "UDP") :test #'equal)
                         append (loop for (address target-port) in (funcall raw-backends-of service port)
                                      when (and (stringp address) (not (find #\: address))
                                                (typep target-port '(integer 1 65535)))
                                        collect (service-lb-risk-key address target-port protocol))))
    :test #'equalp :from-end t)
   #'service-risk-key<))

(defstruct (service-lb-controller (:constructor %make-service-lb-controller
                                      (store dataplane node-name endpoint-steerer)))
  "Drives the socket LB maps from the durable store's Service/endpoint state."
  store
  dataplane
  node-name                    ; this node, for traffic policies and topology hints
  endpoint-steerer             ; bounded network-quality/locality selector
  (applied-service-keys nil)   ; VIP key byte-vectors currently in the service map
  (map-state-adopted-p t)      ; fresh maps are empty; retained maps need inventory
  (applied-backend-keys nil)   ; (family . slot-key) pairs, including sparse retained slots
  (applied-slot-count 0)       ; slot count in the last successfully applied plan
  (applied-index-keys nil)     ; affinity index keys currently in the index map
  (applied-risk-keys nil)      ; retained source-risk keys; never withdrawn ahead of live flows
  (applied-signature nil))     ; last applied plan, for no-op skipping

(defun make-service-lb-controller (store dataplane &optional node-name &key endpoint-steerer)
  "Drive DATAPLANE's maps from STORE for the node NODE-NAME."
  (let ((controller (%make-service-lb-controller store dataplane node-name endpoint-steerer)))
    (setf (service-lb-controller-map-state-adopted-p controller)
          (not (gr8s.network:service-lb-dataplane-reopened-p dataplane)))
    controller))

(defun service-lb-entry-family (entry kind)
  "Infer ENTRY's address family from the byte width of its KIND-specific key or value."
  (let ((size (length (ecase kind
                        (:service (car entry))
                        (:backend (cdr entry))
                        (:index (car entry))))))
    (ecase kind
      (:service (ecase size (8 :ipv4) (20 :ipv6)))
      (:backend (ecase size (8 :ipv4) (20 :ipv6)))
      (:index (ecase size (16 :ipv4) (40 :ipv6))))))

(defun service-lb-family-map (dataplane family kind)
  "Return DATAPLANE's FAMILY map for KIND."
  (ecase kind
    (:service (service-lb-service-table dataplane family))
    (:backend (service-lb-backend-table dataplane family))
    (:index (service-lb-map dataplane (ecase family
                                       (:ipv4 "gr8s_backend_index_v4")
                                       (:ipv6 "gr8s_backend_index_v6"))))))

(defun service-lb-delete-if-present (delete map key)
  "An absent key already satisfies withdrawal, including after a partial retry."
  (handler-case (funcall delete map key)
    (whistler/loader:bpf-error (condition)
      (unless (= sb-posix:enoent (whistler/loader::bpf-error-errno condition))
        (error condition)))))

(defun service-lb-adopt-map-state (controller next-key)
  "Inventory retained control maps without publishing an incomplete read.
Caller holds the dataplane lock. Only control maps are read; established flow
and affinity maps retain their kernel state across the restart."
  (unless (service-lb-controller-map-state-adopted-p controller)
    (let ((dataplane (service-lb-controller-dataplane controller))
          (services nil) (backends nil) (indices nil) (risks nil))
      (dolist (family '(:ipv4 :ipv6))
        (dolist (kind '(:service :backend :index))
          (let ((map (service-lb-family-map dataplane family kind)))
            (when map
              (loop for key = (funcall next-key map nil) then (funcall next-key map key)
                    while key
                    do (ecase kind
                         (:service (push (copy-seq key) services))
                         (:backend (push (cons family (copy-seq key)) backends))
                         (:index (push (copy-seq key) indices))))))))
      (let ((risk-map (service-lb-map dataplane "gr8s_nat_risk_v2")))
        (when risk-map
          (loop for key = (funcall next-key risk-map nil) then (funcall next-key risk-map key)
                while key do (push (copy-seq key) risks))))
      (setf (service-lb-controller-applied-service-keys controller) services
            (service-lb-controller-applied-backend-keys controller) backends
            (service-lb-controller-applied-index-keys controller) indices
            (service-lb-controller-applied-risk-keys controller) risks
            (service-lb-controller-map-state-adopted-p controller) t))))

(defun service-lb-withdraw-unused-selection
    (controller new-service-keys new-backend-keys new-index-keys delete)
  "Remove stale selectors and slots, retrying safely after a partial delete."
  (let ((dataplane (service-lb-controller-dataplane controller)))
    (dolist (old (service-lb-controller-applied-service-keys controller))
      (unless (member old new-service-keys :test #'equalp)
        (service-lb-delete-if-present delete
         (service-lb-family-map dataplane
                                (if (= 8 (length old)) :ipv4 :ipv6) :service)
         old)))
    (dolist (old (service-lb-controller-applied-backend-keys controller))
      (unless (member old new-backend-keys :test #'equalp)
        (let ((map (service-lb-family-map dataplane (car old) :backend)))
          (when map (service-lb-delete-if-present delete map (cdr old))))))
    (dolist (old (service-lb-controller-applied-index-keys controller))
      (unless (member old new-index-keys :test #'equalp)
        (let ((map (service-lb-family-map dataplane
                                          (if (= 16 (length old)) :ipv4 :ipv6) :index)))
          (when map (service-lb-delete-if-present delete map old)))))))

(defun service-lb-plan-retains-selection-p
    (old-services old-backends new-services new-backends)
  "True when every old VIP can still select only backends in the new plan.
An additive update may hold the old approved map while new receiver proof is
staged. A removed backend or changed Service policy must withdraw it instead.
This checks the plan only; the caller must separately validate the old cluster
grant and exact owner/receiver incarnations."
  (when (null old-services)
    (return-from service-lb-plan-retains-selection-p nil))
  (labels ((backend-values (service backends)
             (let* ((value (cdr service))
                    (count (netlink-read-integer value 0 2))
                    (base (netlink-read-integer value 4 4)))
               (loop for slot from base below (+ base count)
                     for entry = (find slot backends :test #'=
                                       :key (lambda (row)
                                              (netlink-read-integer (car row) 0 4)))
                     unless entry do (return-from service-lb-plan-retains-selection-p nil)
                     collect (cdr entry))))
           (multiset-subset-p (old new)
             (let ((remaining (copy-list new)))
               (dolist (value old t)
                 (let ((position (position value remaining :test #'equalp)))
                   (unless position (return-from multiset-subset-p nil))
                   (setf remaining (remove value remaining :count 1 :test #'equalp)))))))
    (every (lambda (old)
             (let ((new (assoc (car old) new-services :test #'equalp)))
               (and new
                    (every (lambda (offset)
                             (= (netlink-read-integer (cdr old) offset
                                                      (if (= offset 2) 2 4))
                                (netlink-read-integer (cdr new) offset
                                                      (if (= offset 2) 2 4))))
                           '(2 8 12))
                    (multiset-subset-p (backend-values old old-backends)
                                       (backend-values new new-backends)))))
           old-services)))

(defun converge-service-lb-controller
    (controller
     &key (publish-services-p t)
          (update #'whistler/loader:map-update)
          (delete #'whistler/loader:map-delete)
          (next-key #'whistler/loader:map-get-next-key)
          (list-services
           (lambda () (list-core-resources (service-lb-controller-store controller) "services")))
          (risk-backends-of
           (lambda (service port)
             (service-risk-raw-backends (service-lb-controller-store controller) service port)))
          (endpoints-of
           (let* ((store (service-lb-controller-store controller))
                  (node-name (service-lb-controller-node-name controller))
                  (zone (service-node-zone store node-name)))
             (lambda (service port)
               (multiple-value-bind (internal external local-origin ready-local any)
                   (service-port-backends store service port :node-name node-name :zone zone)
                 (declare (ignore external ready-local))
                 (let ((steer (service-lb-controller-endpoint-steerer controller)))
                   (values (if steer (funcall steer internal) internal)
                           (if steer (funcall steer local-origin) local-origin)
                           (not any)))))))
          (list-host-ports
           (let ((store (service-lb-controller-store controller))
                 (node-name (service-lb-controller-node-name controller)))
             (lambda ()
               (loop for key being the hash-keys
                       of (gr8s.network::desired-host-port-targets store :node-name node-name)
                       using (hash-value value)
                     collect (cons key value)))))
          (list-node-addresses
           (let ((store (service-lb-controller-store controller)))
             (lambda () (service-lb-node-addresses store)))))
  "Recompute the desired LB table and apply the difference to the maps.
Writes every backend before the service that references it (so the program never
reads a VIP whose slots are missing), then removes freed backend slots and
withdrawn VIPs. When PUBLISH-SERVICES-P is false, publish the full risk inventory
but withdraw Service selection tables; this is the first phase of v2 activation.
When it is :RETAIN, keep only a previously applied plan whose Service settings
and backend tuples remain valid in the current plan. The caller must supply a
server-validated retained owner/receiver grant before requesting this mode.
A plan identical to the last applied one writes nothing."
  (bt:with-lock-held ((gr8s.network:service-lb-dataplane-lock
                       (service-lb-controller-dataplane controller)))
    (service-lb-adopt-map-state controller next-key)
    (let* ((dataplane (service-lb-controller-dataplane controller))
           (risk-map (service-lb-map dataplane "gr8s_nat_risk_v2"))
           (services (funcall list-services))
           (old-signature (service-lb-controller-applied-signature controller)))
     (multiple-value-bind (desired-services desired-backends desired-slot-count desired-indices)
      (if publish-services-p
          (service-lb-plan services endpoints-of (funcall list-host-ports)
                           (funcall list-node-addresses))
          (values nil nil 0 nil))
      (let* ((retained-p
               (and (eq publish-services-p :retain) old-signature
                    (service-lb-plan-retains-selection-p
                     (first old-signature) (second old-signature)
                     desired-services desired-backends)))
             (publish-selection-p (or (eq publish-services-p t) retained-p))
             (service-entries (cond (retained-p (first old-signature))
                                    (publish-selection-p desired-services)))
             (backend-entries (cond (retained-p (second old-signature))
                                    (publish-selection-p desired-backends)))
             (index-entries (cond (retained-p (third old-signature))
                                  (publish-selection-p desired-indices)))
             (slot-count (if retained-p
                             (service-lb-controller-applied-slot-count controller)
                             desired-slot-count))
             (risk-keys (when risk-map (service-risk-keys services risk-backends-of)))
             (signature (list service-entries backend-entries index-entries risk-keys)))
        (unless (equalp signature (service-lb-controller-applied-signature controller))
          (let* ((new-keys (mapcar #'car service-entries))
                 (new-index-keys (mapcar #'car index-entries))
                 (new-backend-keys
                   (mapcar (lambda (entry)
                             (cons (service-lb-entry-family entry :backend) (car entry)))
                           backend-entries)))
            ;; A retained selector must be removed even when risk publication
            ;; subsequently fails. Otherwise restart could serve through an old
            ;; VIP while its new/empty risk map is still incomplete.
            (unless publish-selection-p
              (service-lb-withdraw-unused-selection
               controller new-keys new-backend-keys new-index-keys delete))
            ;; Publish risk before exposing a new Service/backend tuple. Retain
            ;; withdrawn risk keys until live v2 flows can be proved drained;
            ;; an early delete could reintroduce an inverse-request collision.
            (when risk-map
              (let ((present (make-array 4 :element-type '(unsigned-byte 8)
                                           :initial-contents '(1 0 0 0))))
                (dolist (key risk-keys)
                  (unless (member key (service-lb-controller-applied-risk-keys controller)
                                  :test #'equalp)
                    (funcall update risk-map key present)))))
            ;; Add/update first: backends and where each now sits, then the services that point at them.
            (dolist (entry backend-entries)
              (funcall update
                       (service-lb-family-map dataplane (service-lb-entry-family entry :backend) :backend)
                       (car entry) (cdr entry)))
            (dolist (entry index-entries)
              (let ((map (service-lb-family-map dataplane
                                                (service-lb-entry-family entry :index) :index)))
                (when map (funcall update map (car entry) (cdr entry)))))
            (dolist (entry service-entries)
              (funcall update
                       (service-lb-family-map dataplane (service-lb-entry-family entry :service) :service)
                       (car entry) (cdr entry)))
            ;; The normal path retains its risk-before-exposure order, then
            ;; withdraws old selectors after new ones are fully published.
            (when publish-selection-p
              (service-lb-withdraw-unused-selection
               controller new-keys new-backend-keys new-index-keys delete))
            (setf (service-lb-controller-applied-backend-keys controller) new-backend-keys
                  (service-lb-controller-applied-index-keys controller) new-index-keys
                  (service-lb-controller-applied-risk-keys controller)
                  (union risk-keys (service-lb-controller-applied-risk-keys controller)
                         :test #'equalp)
                  (service-lb-controller-applied-service-keys controller) new-keys
                  (service-lb-controller-applied-slot-count controller) slot-count
                  (service-lb-controller-applied-signature controller) signature)))
        retained-p)))))

(defun service-lb-risk-published-p
    (controller &key (lookup #'whistler/loader:map-lookup)
                     (list-services
                      (lambda () (list-core-resources
                                  (service-lb-controller-store controller) "services")))
                     (risk-backends-of
                      (lambda (service port)
                        (service-risk-raw-backends
                         (service-lb-controller-store controller) service port))))
  "Prove the current local discovery projection's risk keys exist in the
pinned v2 map after a successful convergence. This is a node-local proof;
cluster-wide receiver acknowledgement is a separate activation requirement."
  (bt:with-lock-held ((gr8s.network:service-lb-dataplane-lock
                       (service-lb-controller-dataplane controller)))
    (let* ((map (service-lb-map (service-lb-controller-dataplane controller)
                                "gr8s_nat_risk_v2"))
           (signature (service-lb-controller-applied-signature controller))
           (required (and map signature
                          (service-risk-keys (funcall list-services) risk-backends-of))))
      (and map signature
           (equalp required (fourth signature))
           (every (lambda (key)
                    (let ((value (funcall lookup map key)))
                      (and (typep value '(simple-array (unsigned-byte 8) (4)))
                           (plusp (netlink-read-integer value 0 4)))))
                  required)))))
