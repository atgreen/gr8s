;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Manage node registration, readiness leases, PodCIDR allocation, underlay
;;;; identity, and deterministic Pod placement.  Scheduling prefers the ready
;;;; node with the fewest nonterminal Pods, preserves explicit assignments, and
;;;; keeps observed workload status separate from desired Pod objects.

(in-package #:gr8s.controllers)

(defparameter +default-cluster-pod-cidr+ "10.80.0.0/12")
(defparameter +default-node-pod-prefix+ 20)

(defun node-conflict (control &rest arguments)
  "Signal a Kubernetes Conflict error formatted by CONTROL and ARGUMENTS."
  (error 'kubernetes-error
         :status-code 409
         :reason "Conflict"
         :message (apply #'format nil control arguments)))

(defun same-node-identity-p (left right)
  "Return true when LEFT and RIGHT identify the same persisted node."
  (and (string= (node-record-id left) (node-record-id right))
       (string= (node-record-name left) (node-record-name right))
       (string= (node-record-pod-cidr left) (node-record-pod-cidr right))))

(defun register-node (store node)
  "Register NODE idempotently while rejecting identity and PodCIDR collisions."
  (with-store-lock (store)
    (let ((same-name (stage-node-write store (node-record-name node))))
      (when same-name
        (if (same-node-identity-p same-name node)
            (return-from register-node same-name)
            (node-conflict "Node name ~A is already claimed"
                           (node-record-name node))))
      (loop for existing being the hash-values of (pod-store-nodes store)
            do (when (string= (node-record-id existing) (node-record-id node))
                 (node-conflict "Node identity ~A is already claimed"
                                (node-record-id node)))
               (when (and (plusp (length (node-record-pod-cidr node)))
                          (string= (node-record-pod-cidr existing) (node-record-pod-cidr node)))
                 (node-conflict "PodCIDR ~A is already claimed"
                                (node-record-pod-cidr node))))
      (setf (node-record-ready-p node) nil
            (node-record-last-heartbeat node) nil
            (node-record-creation-timestamp node) (or (node-record-creation-timestamp node) (current-timestamp))
            (gethash (node-record-name node) (pod-store-nodes store)) node)
      (publish-node-change-unlocked store nil node)
      ;; Desired write (the control-plane-assigned podCIDR): replicate (8ia.4).
      (note-node-desired-change store node)
      node)))

(defun get-node-unlocked (store name)
  "Return NAME's node record without acquiring STORE's lock."
  (stage-node-write store name))

(defun get-node (store name)
  "Return NAME's node record, or signal a Kubernetes NotFound error."
  (with-store-lock (store)
    (or (get-node-unlocked store name)
        (gr8s.model:resource-not-found-error "nodes" name))))

(defun list-nodes (store)
  "Return STORE's nodes sorted by name."
  (with-store-lock (store)
    (sort (loop for node being the hash-values of (pod-store-nodes store)
                collect node)
          #'string< :key #'node-record-name)))

(defun mark-node-ready (store name heartbeat &key (lease-duration 15))
  "Mark NAME ready and record its HEARTBEAT lease timestamp."
  (with-store-lock (store)
    (let ((node (or (get-node-unlocked store name)
                    (gr8s.model:resource-not-found-error "nodes" name))))
      (let ((updated (copy-node-record node))
            ;; Only the first heartbeat of a lease changes anything clients can see.
            (old (unless (node-record-ready-p node) (node-api-object node))))
        (setf (node-record-ready-p updated) t
              (node-record-last-heartbeat updated) heartbeat
              (node-record-lease-deadline updated) (+ heartbeat lease-duration)
              (node-record-ready-since updated)
              (or (and (node-record-ready-p node)
                       (node-record-ready-since node))
                  heartbeat))
        (persist-node store updated)
        (setf (node-record-ready-p node) t
              (node-record-last-heartbeat node) heartbeat
              (node-record-lease-deadline node) (node-record-lease-deadline updated)
              (node-record-ready-since node) (node-record-ready-since updated))
        ;; A node an older gr8s registered has no creation time until its agent returns.
        (when (and old (null (node-record-creation-timestamp node)))
          (setf (node-record-creation-timestamp node) (current-timestamp))
          (note-node-desired-change store node))
        (when old
          (publish-node-change-unlocked store old node))
        ;; Every control-plane member runs the expiry monitor, while the live
        ;; agent stream belongs to only one member. Replicate the renewed
        ;; deadline even when the client-visible Ready condition is unchanged.
        (note-node-state-change store node))
      node)))

(defun note-node-runtime-health (store name runtime-down-message)
  "Record whether NAME's container runtime is down, as its agent's heartbeat reported.
NIL or an empty RUNTIME-DOWN-MESSAGE means the runtime is up. A node whose
runtime is down keeps its lease, and so its Pods' phases, but is NotReady and
receives no new Pods, as kubelet reports \"container runtime is down\"."
  (let ((message (and runtime-down-message (plusp (length runtime-down-message))
                      runtime-down-message)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store name)))
        (when (and node (not (equal message (node-record-runtime-down-message node))))
          (let ((old (node-api-object node)))
            (setf (node-record-runtime-down-message node) message)
            (publish-node-change-unlocked store old node)
            (note-node-state-change store node)))
        node))))

(defun note-node-runtime-handlers (store name handlers supplemental-groups-policy)
  "Record the runtime handlers NAME's agent reported, (name recursive-read-only-mounts
user-namespaces) lists, and whether its runtime implements supplementalGroupsPolicy, as the
kubelet's setters fill status.runtimeHandlers and status.features. Only a change republishes."
  (let ((handlers (sort (copy-list handlers) #'string< :key #'first))
        (supplemental (and supplemental-groups-policy t)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store name)))
        (when (and node (not (and (equal handlers (node-record-runtime-handlers node))
                                  (eq supplemental (node-record-supplemental-groups-policy node)))))
          (let ((old (node-api-object node)))
            (setf (node-record-runtime-handlers node) handlers
                  (node-record-supplemental-groups-policy node) supplemental)
            (publish-node-change-unlocked store old node)))
        node))))

(defun note-node-device-capacity (store name capacity)
  "Record every device NAME's device plugins have, healthy or not (CAPACITY, a resource-to-count
table), the Node's capacity for each, as the kubelet reports it. Only a change republishes."
  (with-store-lock (store)
    (let ((node (get-node-unlocked store name)))
      (when (and node (not (equalp capacity (node-record-device-capacity node))))
        (let ((old (node-api-object node)))
          (setf (node-record-device-capacity node) capacity)
          (publish-node-change-unlocked store old node)))
      node)))

(defun note-node-pressure (store name memory-pressure disk-pressure pid-pressure)
  "Record the node-pressure signals NAME's agent reported on its last heartbeat.
These surface as the kubelet MemoryPressure/DiskPressure/PIDPressure Node
conditions. Only a change republishes the Node, so steady heartbeats are cheap."
  (with-store-lock (store)
    (let ((node (get-node-unlocked store name)))
      (when (and node
                 (or (not (eq (and memory-pressure t) (node-record-memory-pressure node)))
                     (not (eq (and disk-pressure t) (node-record-disk-pressure node)))
                     (not (eq (and pid-pressure t) (node-record-pid-pressure node)))))
        (let ((old (node-api-object node)))
          (setf (node-record-memory-pressure node) (and memory-pressure t)
                (node-record-disk-pressure node) (and disk-pressure t)
                (node-record-pid-pressure node) (and pid-pressure t))
          (publish-node-change-unlocked store old node)
          (note-node-state-change store node)))
      node)))

(defun mark-node-not-ready (store name)
  "Mark NAME not ready while preserving its registered identity."
  (with-store-lock (store)
    (let ((node (or (get-node-unlocked store name)
                    (gr8s.model:resource-not-found-error "nodes" name))))
      (persist-node-unavailable store node)
      node)))

(defun persist-node-unavailable (store node)
  "Checkpoint unavailable state before changing NODE under STORE's lock."
  (let ((updated (copy-node-record node))
        (old (node-api-object node)))
    (setf (node-record-ready-p updated) nil
          (node-record-runtime-down-message updated) nil
          (node-record-ready-since updated) nil)
    (persist-node store updated)
    (setf (node-record-ready-p node) nil
          (node-record-runtime-down-message node) nil
          (node-record-ready-since node) nil)
    (publish-node-change-unlocked store old node)
    (note-node-state-change store node)))

(defun expire-node-heartbeats (store oldest-acceptable-heartbeat &key now)
  "Mark stale ready nodes unavailable and return the records that expired."
  (with-store-lock (store)
    (loop for node being the hash-values of (pod-store-nodes store)
          when (and (node-record-ready-p node)
                    (if (and now (node-record-lease-deadline node))
                        (< (node-record-lease-deadline node) now)
                        (or (null (node-record-last-heartbeat node))
                            (< (node-record-last-heartbeat node) oldest-acceptable-heartbeat))))
            collect (let ((working (stage-node-write store (node-record-name node))))
                      (persist-node-unavailable store working) working))))

(defun parse-ipv4-integer (address)
  "Parse dotted-decimal ADDRESS into an unsigned 32-bit integer."
  (let ((parts (uiop:split-string address :separator '(#\.))))
    (unless (= 4 (length parts))
      (error "Invalid IPv4 address ~S" address))
    (reduce (lambda (result part)
              (let ((octet (parse-integer part :junk-allowed nil)))
                (unless (<= 0 octet 255)
                  (error "Invalid IPv4 address ~S" address))
                (+ (ash result 8) octet)))
            parts :initial-value 0)))

(defun format-ipv4-integer (address)
  "Render an unsigned 32-bit ADDRESS as dotted-decimal IPv4."
  (format nil "~D.~D.~D.~D"
          (ldb (byte 8 24) address)
          (ldb (byte 8 16) address)
          (ldb (byte 8 8) address)
          (ldb (byte 8 0) address)))

(defun parse-ipv4-cidr (cidr)
  "Return CIDR's IPv4 address integer and prefix length as two values."
  (let ((parts (uiop:split-string cidr :separator '(#\/))))
    (unless (= 2 (length parts))
      (error "Invalid IPv4 CIDR ~S" cidr))
    (let ((prefix (parse-integer (second parts) :junk-allowed nil)))
      (unless (<= 0 prefix 32)
        (error "Invalid IPv4 CIDR prefix ~S" cidr))
      (values (parse-ipv4-integer (first parts)) prefix))))

(defun ipv4-prefixes-overlap-p (left right)
  "Compare IPv4 prefixes, including /32 host routes, for any intersection."
  (multiple-value-bind (a a-prefix) (parse-ipv4-cidr left)
    (multiple-value-bind (b b-prefix) (parse-ipv4-cidr right)
      (let ((shift (- (min a-prefix b-prefix) 32)))
        (= (ash a shift) (ash b shift))))))

(defun canonical-node-underlay-address (address)
  "Validate and canonicalize a non-loopback unicast IPv4 underlay ADDRESS."
  (unless (and (stringp address) (plusp (length address)))
    (error "node underlay address must be a unicast IPv4 address"))
  (let ((integer (parse-ipv4-integer address)))
    (unless (and (<= #x01000000 integer) (< integer #xe0000000)
                 (/= 127 (ldb (byte 8 24) integer)))
      (error "node underlay address must be a non-loopback unicast IPv4 address"))
    (format-ipv4-integer integer)))

(defun update-node-underlay-address (store node-name address)
  "Persist NODE-NAME's unique underlay ADDRESS, returning true when changed."
  (unless (string= address "")
    (setf address (canonical-node-underlay-address address)))
  (with-store-lock (store)
    (let ((node (get-node-unlocked store node-name)))
      (unless node (node-conflict "Node ~A is not registered" node-name))
      (when (string= address (node-record-underlay-address node))
        (return-from update-node-underlay-address nil))
      (unless (string= address "")
        (maphash (lambda (name other)
                   (when (and (not (string= name node-name))
                              (string= address (node-record-underlay-address other)))
                     (node-conflict "Underlay address ~A is already claimed" address)))
                 (pod-store-nodes store)))
      (let ((previous (node-record-underlay-address node))
            (old (node-api-object node)))
        (setf (node-record-underlay-address node) address)
        (handler-case (persist-node store node)
          (error (condition)
            (setf (node-record-underlay-address node) previous)
            (error condition)))
        (publish-node-change-unlocked store old node))))
  t)

(defun update-node-wireguard-public-key (store node-name public-key)
  "Persist NODE-NAME's authenticated WireGuard PUBLIC-KEY, returning true when changed."
  (unless (or (zerop (length public-key)) (= 32 (length public-key)))
    (error "WireGuard public keys must be empty or exactly 32 bytes"))
  (let ((public-key (copy-seq public-key)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (unless node (node-conflict "Node ~A is not registered" node-name))
        (when (equalp public-key (node-record-wireguard-public-key node))
          (return-from update-node-wireguard-public-key nil))
        (let ((updated (copy-node-record node)))
          (setf (node-record-wireguard-public-key updated) public-key)
          (persist-node store updated)
          (setf (node-record-wireguard-public-key node) public-key)
          (note-node-state-change store node)))))
  t)

(defun parse-pod-cidr (cidr)
  "Return CIDR's family, integer address, prefix and address width."
  (let ((slash (and (stringp cidr) (position #\/ cidr))))
    (unless slash (error "Invalid Pod CIDR ~S" cidr))
    (let* ((address (subseq cidr 0 slash))
           (ipv6-p (not (null (find #\: address))))
           (bits (if ipv6-p 128 32))
           (prefix (parse-integer cidr :start (1+ slash) :junk-allowed nil))
           (value (if ipv6-p (ipv6-integer address) (parse-ipv4-integer address))))
      (unless (<= 0 prefix bits) (error "Invalid Pod CIDR prefix ~S" cidr))
      (values (if ipv6-p :ipv6 :ipv4) value prefix bits))))

(defun format-pod-address (family value)
  "Format VALUE as an address in FAMILY."
  (if (eq family :ipv6) (format-ipv6-integer value) (format-ipv4-integer value)))

(defun pod-cidrs-overlap-p (left right)
  "Return whether same-family Pod CIDRs LEFT and RIGHT intersect."
  (multiple-value-bind (left-family left-value left-prefix left-bits) (parse-pod-cidr left)
    (multiple-value-bind (right-family right-value right-prefix right-bits) (parse-pod-cidr right)
      (and (eq left-family right-family)
           (= left-bits right-bits)
           (let ((shift (- (min left-prefix right-prefix) left-bits)))
             (= (ash left-value shift) (ash right-value shift)))))))

(defun update-node-wireguard-endpoints
    (store node-name endpoints
     &key (reflexive-observed-at nil reflexive-observed-at-p))
  "Validate and persist NODE-NAME's authenticated WireGuard endpoint tuples."
  (let* ((names nil)
         (canonical
          (loop for endpoint in endpoints
                for name = (first endpoint)
                for address = (second endpoint)
                for port = (third endpoint)
                do (unless (dns-label-p name)
                     (error "WireGuard endpoint names must be lowercase DNS labels"))
                   (when (member name names :test #'equal)
                     (error "duplicate WireGuard endpoint name: ~A" name))
                   (push name names)
                   (unless (and (integerp port) (<= 1 port 65535))
                     (error "WireGuard endpoint ports must be between 1 and 65535"))
                collect (list name (canonical-node-underlay-address address) port))))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (unless node (node-conflict "Node ~A is not registered" node-name))
        (when (and (equal canonical (node-record-wireguard-endpoints node))
                   (or (not reflexive-observed-at-p)
                       (eql reflexive-observed-at
                            (node-record-wireguard-reflexive-observed-at node))))
          (return-from update-node-wireguard-endpoints nil))
        (let ((updated (copy-node-record node)))
          (setf (node-record-wireguard-endpoints updated) canonical)
          (when reflexive-observed-at-p
            (setf (node-record-wireguard-reflexive-observed-at updated)
                  reflexive-observed-at))
          (persist-node store updated)
          (setf (node-record-wireguard-endpoints node) canonical)
          (when reflexive-observed-at-p
            (setf (node-record-wireguard-reflexive-observed-at node)
                  reflexive-observed-at))
          (note-node-state-change store node)))))
  t)

(defun allocate-node-pod-cidr-unlocked (store cluster-cidr node-prefix)
  "Return the first free NODE-PREFIX block within CLUSTER-CIDR. Caller holds STORE's lock."
  (multiple-value-bind (family address cluster-prefix bits) (parse-pod-cidr cluster-cidr)
    (unless (<= cluster-prefix node-prefix bits)
      (error "Node prefix /~D does not fit cluster CIDR ~A"
             node-prefix cluster-cidr))
    (let* ((cluster-mask (if (zerop cluster-prefix)
                             0
                             (ldb (byte bits 0)
                                  (ash (1- (ash 1 bits)) (- bits cluster-prefix)))))
           (base (logand address cluster-mask))
           (block-size (ash 1 (- bits node-prefix)))
           (block-count (ash 1 (- node-prefix cluster-prefix))))
      (loop for index below block-count
            for candidate = (format nil "~A/~D"
                                    (format-pod-address family
                                     (+ base (* index block-size)))
                                    node-prefix)
            unless (loop for node being the hash-values
                           of (pod-store-nodes store)
                         thereis (loop for assigned across (node-record-all-pod-cidrs node)
                                       thereis (pod-cidrs-overlap-p candidate assigned)))
              return candidate
            finally (error "No free /~D PodCIDR remains in ~A"
                           node-prefix cluster-cidr)))))

(defun normalize-pod-pool-geometry (cluster-cidrs node-prefixes)
  "Return ordered CIDR and prefix lists, accepting the legacy singular form."
  (let ((cidrs (etypecase cluster-cidrs
                 (string (list cluster-cidrs))
                 (vector (coerce cluster-cidrs 'list))
                 (list cluster-cidrs)))
        (prefixes (etypecase node-prefixes
                    (integer (list node-prefixes))
                    (vector (coerce node-prefixes 'list))
                    (list node-prefixes))))
    (unless (and cidrs (= (length cidrs) (length prefixes)))
      (error "Pod pool CIDRs and node prefixes must be non-empty and have equal lengths"))
    (let ((families (mapcar (lambda (cidr) (nth-value 0 (parse-pod-cidr cidr))) cidrs)))
      (unless (= (length families) (length (remove-duplicates families)))
        (error "Pod pool may contain at most one CIDR per address family")))
    (values cidrs prefixes)))

(defun allocate-node-pod-cidrs-unlocked (store cluster-cidrs node-prefixes)
  "Allocate one deterministic node block from every configured Pod address family."
  (multiple-value-bind (cidrs prefixes)
      (normalize-pod-pool-geometry cluster-cidrs node-prefixes)
    (map 'vector (lambda (cidr prefix)
                   (allocate-node-pod-cidr-unlocked store cidr prefix))
         cidrs prefixes)))

(defun allocate-node-pod-cidr (store cluster-cidr node-prefix)
  "Return the first free NODE-PREFIX block within CLUSTER-CIDR."
  (with-store-lock (store)
    (allocate-node-pod-cidr-unlocked store cluster-cidr node-prefix)))

(defun allocate-node-pod-cidrs (store cluster-cidrs node-prefixes)
  "Return one free node block for every configured cluster Pod CIDR."
  (with-store-lock (store)
    (allocate-node-pod-cidrs-unlocked store cluster-cidrs node-prefixes)))

(defun install-node-enrollment-command
    (store node-id node-name cluster-cidr node-prefix creation-timestamp)
  "Apply one Raft-ordered node enrollment against STORE's committed node index.
Every replica allocates from the same preceding log state, so concurrent member
enrollments receive distinct PodCIDRs without replacing the complete node index."
  (bt:with-lock-held ((pod-store-lock store))
    (let ((existing (get-node-unlocked store node-name)))
      (when existing
        ;; A previous apply may have indexed this exact enrollment before its
        ;; file write failed. Finish the durable write before acknowledging a
        ;; retry; preserve the allocated CIDRs and revision.
        (persist-node store existing)
        (gr8s.store::save-consensus-pod-revision-unlocked store)
        (return-from install-node-enrollment-command existing))
      (loop for node being the hash-values of (pod-store-nodes store)
            when (string= node-id (node-record-id node))
              do (node-conflict "Node identity ~A is already claimed" node-id))
      (let* ((pod-cidrs (allocate-node-pod-cidrs-unlocked store cluster-cidr node-prefix))
             (node
               (make-node-record
                :id node-id :name node-name
                :pod-cidr (aref pod-cidrs 0) :pod-cidrs pod-cidrs
                :creation-timestamp creation-timestamp)))
        (setf (gethash node-name (pod-store-nodes store)) node)
        ;; A replicated command applies outside any write transaction of the thread that
        ;; applies it, as the store's own replicated installs do (W96: this bound a
        ;; different symbol, gr8s.controllers::*core-write-active*, and so did nothing).
        (let ((gr8s.store:*core-write-active* nil)) (publish-node-change-unlocked store nil node))
        (gr8s.store::save-consensus-pod-revision-unlocked store)
        node))))

(defparameter +resource-claim-delete-protection+ "resource.kubernetes.io/delete-protection"
  "The finalizer upstream's scheduler adds to a claim it allocates, so the claim can't be
deleted, and its devices handed to another Pod, while a Pod still holds them; the resource
claim controller removes it when it deallocates the claim.")

(defun terminal-pod-phase-p (phase)
  "Return true when PHASE is a terminal Kubernetes Pod phase."
  (member phase '("Succeeded" "Failed") :test #'string=))

(defun assigned-nonterminal-pod-count (store node-name)
  "Count nonterminal Pods currently assigned to NODE-NAME."
  (loop for pod being the hash-values of (pod-store-pods store)
        count (and (equal node-name (pod-node-name pod))
                   (not (terminal-pod-phase-p
                         (gethash (pod-uid pod)
                                  (pod-store-pod-observed-phases store)))))))

(defun pod-dra-claim-name-unlocked (store pod reference)
  "Resolve REFERENCE to its direct or controller-generated ResourceClaim name."
  (or (gethash "resourceClaimName" reference)
      (let* ((reference-name (gethash "name" reference))
             (client-status (gethash (pod-uid pod)
                                     (pod-store-pod-client-statuses store)
                                     (core-object)))
             (status (find reference-name
                           (gethash "resourceClaimStatuses" client-status #())
                           :test #'equal
                           :key (lambda (entry) (gethash "name" entry)))))
        (and status (gethash "resourceClaimName" status)))))

(defun pod-dra-claims-unlocked (store pod)
  "Return POD's resolved ResourceClaims and true, or NIL/NIL until every claim exists and is reservable."
  (let ((claims nil))
    (loop for reference across (gethash "resourceClaims" (gethash "spec" (pod-to-object pod)) #())
          for name = (pod-dra-claim-name-unlocked store pod reference)
          do (unless name (return-from pod-dra-claims-unlocked (values nil nil)))
             (let ((claim (gethash (core-resource-key "resourceclaims" (pod-namespace pod) name)
                                   (pod-store-resources store))))
               (unless claim
                 (return-from pod-dra-claims-unlocked (values nil nil)))
               (let* ((reserved (gethash "reservedFor" (gethash "status" claim (core-object)) #()))
                      (mine (find (pod-uid pod) reserved :test #'equal
                                  :key (lambda (consumer) (gethash "uid" consumer)))))
                 ;; As upstream: a claim being deleted takes no new consumers.
                 (when (and (gethash "deletionTimestamp" (gethash "metadata" claim)) (not mine))
                   (return-from pod-dra-claims-unlocked (values nil nil)))
                 ;; As upstream (KEP-4381): several Pods may share a claim, up to its consumer limit.
                 (locally
                     ;; Its defparameter is in a file compiled after this one.
                     (declare (special gr8s.resources::*resource-claim-reserved-for-max-size*))
                   (when (and (>= (length reserved) gr8s.resources::*resource-claim-reserved-for-max-size*)
                              (not mine))
                     (return-from pod-dra-claims-unlocked (values nil nil)))))
               (push claim claims)))
    ;; KEP-5004: the claim made for the Pod's DRA extended resources, recorded in its status.
    (let* ((status (gethash "extendedResourceClaimStatus"
                            (gethash (pod-uid pod) (pod-store-pod-client-statuses store) (core-object))))
           (name (and (hash-table-p status) (gethash "resourceClaimName" status))))
      (when name
        (let ((claim (gethash (core-resource-key "resourceclaims" (pod-namespace pod) name) (pod-store-resources store))))
          (unless claim (return-from pod-dra-claims-unlocked (values nil nil)))
          (push claim claims))))
    (values (nreverse claims) t)))

(defun dra-device-key (driver pool device)
  "Return the identity used to prevent one DRA device from being allocated twice."
  (list driver pool device))

(defun dra-quantity-add (left right)
  "Return the exact sum of two Kubernetes resource quantities."
  (let* ((scale (min (gr8s.kubelet::container-quantity-scale left)
                     (gr8s.kubelet::container-quantity-scale right)))
         (left-coefficient
           (* (gr8s.kubelet::container-quantity-coefficient left)
              (expt 10 (- (gr8s.kubelet::container-quantity-scale left) scale))))
         (right-coefficient
           (* (gr8s.kubelet::container-quantity-coefficient right)
              (expt 10 (- (gr8s.kubelet::container-quantity-scale right) scale)))))
    (gr8s.kubelet::normalize-container-quantity
     (gr8s.kubelet::make-container-quantity
      :coefficient (+ left-coefficient right-coefficient) :scale scale))))

(defun dra-capacity-usage-add (usage consumed)
  "Return a copy of USAGE with the quantity strings in CONSUMED added."
  (let ((result (if (hash-table-p usage)
                    (copy-core-object usage)
                    (core-object))))
    (maphash
     (lambda (name amount)
       (let ((before (gethash name result "0")))
         (setf (gethash name result)
               (gr8s.kubelet::container-quantity-string
                (dra-quantity-add
                 (gr8s.kubelet::parse-container-quantity before "allocated DRA capacity")
                 (gr8s.kubelet::parse-container-quantity amount "consumed DRA capacity"))))))
     consumed)
    result))

(defun dra-quantity-at-scale (quantity scale)
  "Return QUANTITY's integer coefficient when expressed at SCALE."
  (* (gr8s.kubelet::container-quantity-coefficient quantity)
     (expt 10 (- (gr8s.kubelet::container-quantity-scale quantity) scale))))

(defun dra-quantity-round-up (requested minimum step)
  "Round REQUESTED upward to MINIMUM plus an integer multiple of STEP."
  (when (minusp (gr8s.kubelet::container-quantity-compare requested minimum))
    (return-from dra-quantity-round-up minimum))
  (let* ((scale (min (gr8s.kubelet::container-quantity-scale requested)
                     (gr8s.kubelet::container-quantity-scale minimum)
                     (gr8s.kubelet::container-quantity-scale step)))
         (requested-value (dra-quantity-at-scale requested scale))
         (minimum-value (dra-quantity-at-scale minimum scale))
         (step-value (dra-quantity-at-scale step scale))
         (difference (- requested-value minimum-value))
         (steps (ceiling difference step-value)))
    (gr8s.kubelet::normalize-container-quantity
     (gr8s.kubelet::make-container-quantity
      :coefficient (+ minimum-value (* steps step-value)) :scale scale))))

(defun dra-resolve-capacity-requests (driver capacity requests)
  "Resolve REQUESTS to CAPACITY's exact keys, or return NIL when they mismatch."
  (let ((resolved (core-object)) (valid t))
    (maphash
     (lambda (request-name amount)
       (let* ((slash (position #\/ request-name))
              (domain (and slash (subseq request-name 0 slash)))
              (identifier (if slash (subseq request-name (1+ slash)) request-name))
              (driver-qualified (format nil "~A/~A" driver identifier))
              (capacity-name
                (cond ((nth-value 1 (gethash request-name capacity)) request-name)
                      ((and (or (null domain) (equal domain driver))
                            (nth-value 1 (gethash identifier capacity)))
                       identifier)
                      ((and (or (null domain) (equal domain driver))
                            (nth-value 1 (gethash driver-qualified capacity)))
                       driver-qualified))))
         (if (or (null capacity-name)
                 (nth-value 1 (gethash capacity-name resolved)))
             (setf valid nil)
             (setf (gethash capacity-name resolved) amount))))
     requests)
    (and valid resolved)))

(defun dra-capacity-consumption (entry requested requested-p)
  "Return ENTRY's policy-adjusted consumption and whether it is valid."
  (let* ((limit (gr8s.kubelet::parse-container-quantity
                 (gethash "value" entry) "device DRA capacity"))
         (policy (gethash "requestPolicy" entry (core-object)))
         (amount (gr8s.kubelet::parse-container-quantity
                  (if requested-p
                      requested
                      (gethash "default" policy (gethash "value" entry)))
                  "requested DRA capacity")))
    (when (minusp (gr8s.kubelet::container-quantity-compare
                   amount (gr8s.kubelet::parse-container-quantity "0" "DRA capacity")))
      (return-from dra-capacity-consumption (values nil nil)))
    (when requested-p
      (let ((values (gethash "validValues" policy))
            (range (gethash "validRange" policy)))
        (cond ((and (vectorp values) (plusp (length values)))
               (let ((rounded
                       (find-if
                        (lambda (candidate)
                          (not (plusp (gr8s.kubelet::container-quantity-compare
                                      amount
                                      (gr8s.kubelet::parse-container-quantity
                                       candidate "DRA capacity policy")))))
                        values)))
                 (unless rounded
                   (return-from dra-capacity-consumption (values nil nil)))
                 (setf amount (gr8s.kubelet::parse-container-quantity
                               rounded "DRA capacity policy"))))
              ((hash-table-p range)
               (let ((minimum (gr8s.kubelet::parse-container-quantity
                               (gethash "min" range) "DRA capacity range"))
                     (step (and (gethash "step" range)
                                (gr8s.kubelet::parse-container-quantity
                                 (gethash "step" range) "DRA capacity range"))))
                 (setf amount (if step
                                  (dra-quantity-round-up amount minimum step)
                                  (if (minusp (gr8s.kubelet::container-quantity-compare
                                              amount minimum))
                                      minimum amount)))
                 (when (and (gethash "max" range)
                            (plusp (gr8s.kubelet::container-quantity-compare
                                    amount
                                    (gr8s.kubelet::parse-container-quantity
                                     (gethash "max" range)
                                     "DRA capacity range"))))
                   (return-from dra-capacity-consumption (values nil nil))))))))
    (values amount
            (not (plusp (gr8s.kubelet::container-quantity-compare amount limit))))))

(defun dra-device-consumed-capacity (driver device usage exact)
  "Return DEVICE's consumption map when EXACT fits remaining capacity, else NIL."
  (let ((capacity (gethash "capacity" device (core-object)))
        (requests (gethash "requests" (gethash "capacity" exact (core-object))
                           (core-object)))
        (consumed (core-object))
        (fits t))
    (let ((resolved (dra-resolve-capacity-requests driver capacity requests)))
      (unless resolved
        (return-from dra-device-consumed-capacity nil))
    (maphash
     (lambda (name entry)
       (multiple-value-bind (requested requested-valid-p)
           (multiple-value-bind (raw present) (gethash name resolved)
             (dra-capacity-consumption entry raw present))
         (if (not requested-valid-p)
             (setf fits nil)
             (let* ((already (if (hash-table-p usage)
                                 (gethash name usage "0") "0"))
                    (total (dra-quantity-add
                            (gr8s.kubelet::parse-container-quantity
                             already "allocated DRA capacity")
                            requested)))
               (when (plusp (gr8s.kubelet::container-quantity-compare
                             total
                             (gr8s.kubelet::parse-container-quantity
                              (gethash "value" entry) "device DRA capacity")))
                 (setf fits nil))
               (setf (gethash name consumed)
                     (gr8s.kubelet::container-quantity-string requested))))))
     capacity)
    (when fits consumed))))

(defun dra-allocated-device-keys-unlocked (store)
  "Return an EQUAL set of devices present in committed ResourceClaim allocations."
  (let ((used (make-hash-table :test #'equal)))
    (loop for object being the hash-values of (pod-store-resources store)
          when (equal "ResourceClaim" (gethash "kind" object))
            do (loop for result across (gethash "results"
                                                  (gethash "devices"
                                                           (gethash "allocation"
                                                                    (gethash "status" object (core-object))
                                                                    (core-object))
                                                           (core-object))
                                                  #())
                     do (let ((key (dra-device-key (gethash "driver" result)
                                                   (gethash "pool" result)
                                                   (gethash "device" result))))
                          (cond ((gethash "shareID" result)
                                 (setf (gethash key used)
                                       (dra-capacity-usage-add
                                        (gethash key used)
                                        (gethash "consumedCapacity" result
                                                 (core-object)))))
                                ((not (gethash "adminAccess" result))
                                 (setf (gethash key used) t))))))
    used))

(defun dra-slice-available-on-node-p (slice node)
  "Return whether every device in SLICE is available on NODE."
  (let ((spec (gethash "spec" slice)))
    (cond ((gethash "allNodes" spec) t)
          ((gethash "nodeName" spec)
           (equal (gethash "nodeName" spec) (node-record-name node)))
          ((gethash "nodeSelector" spec)
           (some (lambda (term) (node-selector-term-matches-p term node))
                 (gethash "nodeSelectorTerms" (gethash "nodeSelector" spec) #())))
          ((gethash "perDeviceNodeSelection" spec) t)
          (t nil))))

(defun dra-device-available-on-node-p (slice device node)
  "Return whether DEVICE from SLICE is accessible on NODE."
  (if (not (gethash "perDeviceNodeSelection" (gethash "spec" slice)))
      t
      (cond ((gethash "allNodes" device) t)
            ((gethash "nodeName" device)
             (equal (gethash "nodeName" device) (node-record-name node)))
            ((gethash "nodeSelector" device)
             (some (lambda (term) (node-selector-term-matches-p term node))
                   (gethash "nodeSelectorTerms" (gethash "nodeSelector" device) #())))
            (t nil))))

(defun dra-current-complete-slices-unlocked (store node)
  "Return current-generation ResourceSlices whose pools are complete on NODE."
  (let ((pools (make-hash-table :test #'equal)) (complete nil))
    (loop for slice being the hash-values of (pod-store-resources store)
          when (equal "ResourceSlice" (gethash "kind" slice))
            do (let* ((spec (gethash "spec" slice))
                      (pool (gethash "pool" spec))
                      (key (list (gethash "driver" spec) (gethash "name" pool))))
                 (push slice (gethash key pools))))
    (maphash
     (lambda (key slices)
       (declare (ignore key))
       (let* ((generation (loop for slice in slices
                                maximize (gethash "generation" (gethash "pool" (gethash "spec" slice)))))
              (current (remove-if-not
                        (lambda (slice)
                          (= generation (gethash "generation" (gethash "pool" (gethash "spec" slice)))))
                        slices))
              (expected (gethash "resourceSliceCount"
                                 (gethash "pool" (gethash "spec" (first current))))))
         (when (= expected (length current))
           (dolist (slice current)
             (when (dra-slice-available-on-node-p slice node) (push slice complete))))))
     pools)
    complete))

(defun dra-device-attribute-value (attribute)
  "Return ATTRIBUTE's single Kubernetes DRA scalar value."
  (loop for field in '("int" "bool" "string" "version")
        do (multiple-value-bind (value present) (gethash field attribute)
             (when present (return value)))))

(defun dra-device-cel-object (driver device)
  "Build the CEL device binding for DRIVER's ResourceSlice DEVICE."
  (let ((attributes (core-object)))
    (maphash
     (lambda (qualified-name attribute)
       (let* ((slash (position #\/ qualified-name :from-end t))
              (domain (if slash (subseq qualified-name 0 slash) driver))
              (name (if slash (subseq qualified-name (1+ slash)) qualified-name))
              (domain-attributes
                (or (gethash domain attributes)
                    (setf (gethash domain attributes) (core-object)))))
         (setf (gethash name domain-attributes) (dra-device-attribute-value attribute))))
     (gethash "attributes" device (core-object)))
    (core-object "driver" driver "attributes" attributes
                 "capacity" (gethash "capacity" device (core-object))
                 "allowMultipleAllocations" (gethash "allowMultipleAllocations" device nil))))

(defun dra-device-matches-selectors-p (driver device selectors)
  "Return whether DRIVER's DEVICE satisfies every CEL selector."
  (let ((binding (dra-device-cel-object driver device)))
    (handler-case
        (loop for selector across selectors
              always (let ((gr8s.resources::*cel-declared-variables* '("device")))
                       (declare (special gr8s.resources::*cel-declared-variables*))
                       (gr8s.resources::evaluate-cel-condition
                        (gr8s.resources::compile-cel-condition
                         (gethash "expression" (gethash "cel" selector)))
                        (list (cons "device" binding)))))
      (error () nil))))

(defun dra-device-tolerates-taint-p (toleration taint)
  "Return whether TOLERATION matches TAINT's scheduling restriction."
  (and (or (equal "" (gethash "effect" toleration ""))
           (equal (gethash "effect" toleration) (gethash "effect" taint)))
       (or (equal "" (gethash "key" toleration ""))
           (equal (gethash "key" toleration) (gethash "key" taint)))
       (let ((operator (gethash "operator" toleration "Equal")))
         (cond ((member operator '("" "Equal") :test #'equal)
                (equal (gethash "value" toleration "")
                       (gethash "value" taint "")))
               ((equal operator "Exists") t)
               (t nil)))))

(defun dra-device-tolerated-p (device exact &optional rule-taints)
  "Return whether EXACT tolerates DEVICE's scheduling taints and RULE-TAINTS, those DeviceTaintRules
put on it (KEP-5055)."
  (loop for taint across (concatenate 'vector (gethash "taints" device #()) rule-taints)
        always (or (not (member (gethash "effect" taint)
                                '("NoSchedule" "NoExecute") :test #'equal))
                   (loop for toleration across (gethash "tolerations" exact #())
                         thereis (dra-device-tolerates-taint-p toleration taint)))))

(defun dra-map-candidate-combinations (function candidates count)
  "Call FUNCTION for COUNT-sized combinations until it returns true."
  (labels ((visit (remaining remaining-count needed selected)
             (cond ((zerop needed) (funcall function (nreverse selected)))
                   ((< remaining-count needed) nil)
                   (t (or (visit (rest remaining) (1- remaining-count) (1- needed)
                                 (cons (first remaining) selected))
                          (visit (rest remaining) (1- remaining-count) needed selected))))))
    (visit candidates (length candidates) count nil)))

(defun dra-candidates-to-results (candidates result-name &optional admin-access)
  "Convert allocation CANDIDATES into status results for RESULT-NAME."
  (map 'vector
       (lambda (candidate)
         (let ((result (core-object "request" result-name
                                    "driver" (first candidate) "pool" (second candidate)
                                    "device" (third candidate)))
               (device (fifth candidate))
               (consumed (sixth candidate)))
           (when admin-access
             (setf (gethash "adminAccess" result) t))
           (when (gethash "allowMultipleAllocations" device)
             (setf (gethash "shareID" result) (generate-uid))
             (when (plusp (hash-table-count consumed))
               (setf (gethash "consumedCapacity" result) consumed)))
           result))
       candidates))

(defun dra-map-exact-request-options-unlocked (function store exact result-name node used)
  "Call FUNCTION for exact-request allocations until it returns true."
  (let* ((class-name (gethash "deviceClassName" exact))
         (class (gethash (core-resource-key "deviceclasses" nil class-name)
                         (pod-store-resources store)))
         (mode (gethash "allocationMode" exact "ExactCount"))
         (count (gethash "count" exact 1))
         (admin-access (gethash "adminAccess" exact))
         (selectors (and class
                         (concatenate 'vector
                                      (gethash "selectors" (gethash "spec" class) #())
                                      (gethash "selectors" exact #()))))
         (matching nil)
         (rules (gr8s.resources::list-core-resources store "devicetaintrules")))
    (unless (and class selectors (member mode '("ExactCount" "All") :test #'equal))
      (return-from dra-map-exact-request-options-unlocked nil))
    (dolist (slice (dra-current-complete-slices-unlocked store node))
      (let* ((spec (gethash "spec" slice))
             (driver (gethash "driver" spec))
             (pool (gethash "name" (gethash "pool" spec))))
        (loop for device across (gethash "devices" spec #())
              for name = (gethash "name" device)
              for usage = (gethash (dra-device-key driver pool name) used)
              for multiple = (gethash "allowMultipleAllocations" device)
              for consumed = (and multiple (not (eq t usage))
                                  (dra-device-consumed-capacity
                                   driver device usage exact))
              when (and (dra-device-available-on-node-p slice device node)
                        (dra-device-tolerated-p device exact
                                                (gr8s.resources::device-taint-rule-taints store driver pool name rules))
                        (dra-device-matches-selectors-p driver device selectors)
                        (or (not multiple) consumed))
                do (push (list driver pool name usage device consumed) matching))))
    (setf matching (sort matching #'string<
                         :key (lambda (candidate)
                                (format nil "~A/~A/~A" (first candidate)
                                        (second candidate) (third candidate)))))
    (if (equal mode "All")
        (let ((pools (make-hash-table :test #'equal)) (options nil))
          (dolist (candidate matching)
            (push candidate (gethash (subseq candidate 0 2) pools)))
          (maphash
           (lambda (key candidates)
             (declare (ignore key))
             (unless (and (not admin-access)
                          (find-if (lambda (candidate)
                                     (and (not (gethash "allowMultipleAllocations"
                                                        (fifth candidate)))
                                          (fourth candidate)))
                                   candidates))
               (push (dra-candidates-to-results
                      (nreverse candidates)
                      result-name admin-access)
                     options)))
           pools)
          (dolist (option (sort options #'string<
                                :key (lambda (option)
                                       (let ((first (aref option 0)))
                                         (format nil "~A/~A" (gethash "driver" first)
                                                 (gethash "pool" first))))))
            (when (funcall function option)
              (return-from dra-map-exact-request-options-unlocked t))))
        (dra-map-candidate-combinations
         (lambda (combination)
           (funcall function (dra-candidates-to-results
                              combination result-name admin-access)))
         (loop for candidate in matching
               unless (and (not admin-access)
                           (not (gethash "allowMultipleAllocations"
                                         (fifth candidate)))
                           (fourth candidate))
               collect candidate)
         count))))

(defun dra-map-request-options-unlocked (function store request node used)
  "Call FUNCTION for REQUEST's allocations in Kubernetes preference order."
  (let ((name (gethash "name" request)) (exact (gethash "exactly" request)))
    (if exact
        (dra-map-exact-request-options-unlocked function store exact name node used)
        (loop for subrequest across (gethash "firstAvailable" request #())
              when (dra-map-exact-request-options-unlocked
                    function store subrequest
                    (format nil "~A/~A" name (gethash "name" subrequest))
                    node used)
                return t))))

(defun dra-result-device-unlocked (store node result)
  "Return RESULT's ResourceSlice device object on NODE."
  (dolist (slice (dra-current-complete-slices-unlocked store node))
    (let ((spec (gethash "spec" slice)))
      (when (and (equal (gethash "driver" result) (gethash "driver" spec))
                 (equal (gethash "pool" result) (gethash "name" (gethash "pool" spec))))
        (let ((device (find (gethash "device" result) (gethash "devices" spec #())
                            :test #'equal :key (lambda (candidate) (gethash "name" candidate)))))
          (when device (return device)))))))

(defun dra-device-qualified-attribute (device driver qualified-name)
  "Return DEVICE's scalar QUALIFIED-NAME attribute and whether it exists."
  (let* ((slash (position #\/ qualified-name :from-end t))
         (domain (and slash (subseq qualified-name 0 slash)))
         (name (if slash (subseq qualified-name (1+ slash)) qualified-name))
         (attributes (gethash "attributes" device (core-object))))
    (multiple-value-bind (attribute present)
        (gethash (if (and domain (not (equal domain driver))) qualified-name name) attributes)
      (values (and present (dra-device-attribute-value attribute)) present))))

(defun dra-constraint-includes-request-p (constraint result-name)
  "Return whether CONSTRAINT applies to RESULT-NAME."
  (let ((requests (gethash "requests" constraint #())))
    (or (zerop (length requests))
        (some (lambda (configured)
                (or (equal configured result-name)
                    (uiop:string-prefix-p (format nil "~A/" configured) result-name)))
              requests))))

(defun dra-constraints-satisfied-p (store claim node results)
  "Return whether RESULTS satisfy CLAIM's cross-device attribute constraints."
  (loop for constraint across (gethash "constraints"
                                       (gethash "devices" (gethash "spec" claim) (core-object))
                                       #())
        always
        (let* ((match-attribute (gethash "matchAttribute" constraint))
               (distinct-attribute (gethash "distinctAttribute" constraint))
               (attribute (or match-attribute distinct-attribute))
              (values nil) (complete t))
          (unless attribute (return-from dra-constraints-satisfied-p nil))
          (loop for result across results
                when (dra-constraint-includes-request-p constraint (gethash "request" result))
                  do (let ((device (dra-result-device-unlocked store node result)))
                       (multiple-value-bind (value present)
                           (and device
                                (dra-device-qualified-attribute
                                 device (gethash "driver" result) attribute))
                         (unless present (setf complete nil))
                         (when present (push value values)))))
          (and complete
               (if match-attribute
                   (or (null values)
                       (every (lambda (value) (equalp value (first values)))
                              (rest values)))
                   (= (length values)
                      (length (remove-duplicates values :test #'equalp))))))))

(defun dra-claim-results-unlocked (store claim node used)
  "Search REQUEST alternatives for the first constraint-satisfying allocation."
  (let ((requests (gethash "requests" (gethash "devices" (gethash "spec" claim) (core-object)) #()))
        (solution nil)
        (claim-used (make-hash-table :test #'equal)))
    (labels ((try-option (option index results)
               (let ((states nil) (conflict nil))
                 (loop for result across option
                       for key = (dra-device-key (gethash "driver" result)
                                                 (gethash "pool" result)
                                                 (gethash "device" result))
                       for shared = (gethash "shareID" result)
                       do (multiple-value-bind (usage usage-present) (gethash key used)
                            (multiple-value-bind (local local-present)
                                (gethash key claim-used)
                              (push (list key usage usage-present local local-present
                                          result shared)
                                    states)
                              (when (if shared
                                        (eq t usage)
                                        (or local-present
                                            (and (not (gethash "adminAccess" result))
                                                 usage-present)))
                                (setf conflict t)))))
                 (unless conflict
                   (dolist (state states)
                     (destructuring-bind (key usage usage-present local local-present
                                          result shared)
                         state
                       (declare (ignore usage-present local local-present))
                       (if shared
                           (setf (gethash key used)
                                 (dra-capacity-usage-add
                                  usage (gethash "consumedCapacity" result
                                                 (core-object))))
                           (setf (gethash key claim-used) t
                                 (gethash key used) t))))
                   (unwind-protect
                        (search-request (1+ index)
                                        (append results (coerce option 'list)))
                     (dolist (state states)
                       (destructuring-bind (key usage usage-present local local-present
                                            result shared)
                           state
                         (declare (ignore result shared))
                         (if usage-present
                             (setf (gethash key used) usage)
                             (remhash key used))
                         (if local-present
                             (setf (gethash key claim-used) local)
                             (remhash key claim-used))))))))
             (search-request (index results)
               (if (= index (length requests))
                   (let ((vector (coerce results 'vector)))
                     (when (dra-constraints-satisfied-p store claim node vector)
                       (setf solution vector)
                       t))
                   (dra-map-request-options-unlocked
                    (lambda (option) (try-option option index results))
                    store (aref requests index) node used))))
      (if (search-request 0 nil)
          (values solution t)
          (values nil nil)))))

(defun dra-selected-request-class (request result-name)
  "Return REQUEST's selected DeviceClass name for allocation RESULT-NAME."
  (let ((exact (gethash "exactly" request)))
    (if exact
        (and (equal result-name (gethash "name" request))
             (gethash "deviceClassName" exact))
        (let* ((prefix (format nil "~A/" (gethash "name" request)))
               (subrequest-name (and (uiop:string-prefix-p prefix result-name)
                                     (subseq result-name (length prefix))))
               (subrequest (and subrequest-name
                                (find subrequest-name (gethash "firstAvailable" request #())
                                      :test #'equal :key (lambda (candidate)
                                                           (gethash "name" candidate))))))
          (and subrequest (gethash "deviceClassName" subrequest))))))

(defun dra-allocation-config-unlocked (store claim results)
  "Return class and claim configuration captured for RESULTS."
  (let* ((devices (gethash "devices" (gethash "spec" claim) (core-object)))
         (requests (gethash "requests" devices #()))
         (classes (make-hash-table :test #'equal))
         (class-order nil)
         (selected-request-names
           (remove-duplicates (map 'list (lambda (result) (gethash "request" result)) results)
                              :test #'equal))
         (config nil))
    (dolist (result-name selected-request-names)
      (loop for request across requests
            for class-name = (dra-selected-request-class request result-name)
            when class-name
              do (unless (gethash class-name classes)
                   (push class-name class-order))
                 (pushnew result-name (gethash class-name classes) :test #'equal)
                 (loop-finish)))
    (dolist (class-name (nreverse class-order))
      (let ((class (gethash (core-resource-key "deviceclasses" nil class-name)
                            (pod-store-resources store)))
            (class-requests (coerce (nreverse (gethash class-name classes)) 'vector)))
        (loop for entry across (gethash "config" (gethash "spec" class) #())
              do (let ((copy (copy-core-object entry)))
                   (setf (gethash "source" copy) "FromClass"
                         (gethash "requests" copy) (copy-seq class-requests))
                   (push copy config)))))
    (loop for entry across (gethash "config" devices #())
          for requested = (gethash "requests" entry #())
          when (or (zerop (length requested))
                   (some (lambda (name)
                           (find name selected-request-names :test
                                 (lambda (configured selected)
                                   (or (equal configured selected)
                                       (uiop:string-prefix-p
                                        (format nil "~A/" configured) selected)))))
                         requested))
            do (let ((copy (copy-core-object entry)))
                 (setf (gethash "source" copy) "FromClaim")
                 (push copy config)))
    (coerce (nreverse config) 'vector)))

(defun dra-allocation-for-claim-unlocked (store claim node used)
  "Build CLAIM's structured allocation on NODE, returning it and success."
  (multiple-value-bind (results ready) (dra-claim-results-unlocked store claim node used)
    (unless ready (return-from dra-allocation-for-claim-unlocked (values nil nil)))
    (values
     (let ((results results))
       (core-object
        "devices" (core-object "results" results
                               "config" (dra-allocation-config-unlocked store claim results))
        "nodeSelector"
        (core-object
         "nodeSelectorTerms"
         (vector (core-object
                  "matchFields"
                  (vector (core-object "key" "metadata.name" "operator" "In"
                                       "values" (vector (node-record-name node)))))))))
     t)))

(defun pod-extended-resource-claim-recorded-p (store pod)
  "Whether POD's status already names the claim for its DRA extended resources."
  (let ((status (gethash "extendedResourceClaimStatus"
                         (gethash (pod-uid pod) (pod-store-pod-client-statuses store) (core-object)))))
    (and (hash-table-p status) (gethash "resourceClaimName" status))))

(defun pod-node-extended-resource-claim-unlocked (store pod node)
  "The claim POD's DRA extended resources need on NODE (KEP-5004), not yet created, or NIL when
NODE serves them all as device-plugin resources or POD's claim already exists. As upstream's
scheduler, a claim that ResourceQuota would refuse makes NODE unfit."
  ;; A Pod bound to a node with no record (a direct binding to a node not yet registered)
  ;; has nothing to decide against: as before, it gets no claim.
  (unless (or (null node) (pod-extended-resource-claim-recorded-p store pod))
    (let ((requests (pod-dra-extended-requests store pod node)))
      (when requests
        (let ((claim (extended-resource-claim-object pod requests)))
          (handler-case (gr8s.resources::enforce-resource-quotas-unlocked store "resourceclaims" (pod-namespace pod) claim)
            (kubernetes-error () (return-from pod-node-extended-resource-claim-unlocked :refused)))
          claim)))))

(defun pod-dra-allocation-plan-unlocked (store pod node)
  "Return POD's claim/allocation plan for NODE and true, or NIL/NIL when unavailable. A claim
for POD's DRA extended resources on NODE that isn't created yet has no name in the plan."
  (multiple-value-bind (claims ready) (pod-dra-claims-unlocked store pod)
    (unless ready (return-from pod-dra-allocation-plan-unlocked (values nil nil)))
    (let ((extended (pod-node-extended-resource-claim-unlocked store pod node)))
      (when (eq extended :refused) (return-from pod-dra-allocation-plan-unlocked (values nil nil)))
      (when extended (setf claims (append claims (list extended)))))
    (let ((used (dra-allocated-device-keys-unlocked store)) (plan nil))
      (dolist (claim claims)
        (let ((allocation (gethash "allocation" (gethash "status" claim (core-object)))))
          (if allocation
              (unless (dra-allocation-available-on-node-p claim node)
                (return-from pod-dra-allocation-plan-unlocked (values nil nil)))
              (multiple-value-bind (new-allocation allocated)
                  (dra-allocation-for-claim-unlocked store claim node used)
                (unless allocated
                  (return-from pod-dra-allocation-plan-unlocked (values nil nil)))
                (setf allocation new-allocation)))
          (push (cons claim allocation) plan)))
      (values (nreverse plan) t))))

(defun dra-allocation-available-on-node-p (claim node)
  "Return whether CLAIM's committed allocation is available on NODE."
  (let* ((allocation (gethash "allocation" (gethash "status" claim)))
         (selector (gethash "nodeSelector" allocation)))
    (or (null selector)
        (some (lambda (term) (node-selector-term-matches-p term node))
              (gethash "nodeSelectorTerms" selector #())))))

(defun pod-dra-node-compatible-p (store pod node)
  "Return whether all claims of POD may be allocated or reserved and used on NODE.
Call with STORE's lock held."
  (nth-value 1 (pod-dra-allocation-plan-unlocked store pod node)))

(defun reserve-pod-dra-claims-unlocked (store pod node)
  "Atomically allocate NODE's devices and reserve every claim for POD. Caller holds STORE's lock."
  (multiple-value-bind (plan ready) (pod-dra-allocation-plan-unlocked store pod node)
    (unless ready (return-from reserve-pod-dra-claims-unlocked nil))
    ;; KEP-5004: as upstream's scheduler does at binding, create the claim for POD's DRA extended
    ;; resources on NODE and record it, with each container's requests, in POD's status.
    (setf plan
          (loop for (claim . allocation) in plan
                collect (if (gethash "name" (gethash "metadata" claim))
                            (cons claim allocation)
                            (let* ((requests (pod-dra-extended-requests store pod node))
                                   (created (create-core-resource store "resourceclaims" claim (pod-namespace pod)))
                                   (name (gethash "name" (gethash "metadata" created))))
                              (gr8s.apiserver::update-pod-client-status
                               store pod
                               (lambda (checkpoint)
                                 (setf (gethash "extendedResourceClaimStatus" checkpoint)
                                       (extended-resource-claim-status name requests))
                                 checkpoint))
                              (cons (gethash (core-resource-key "resourceclaims" (pod-namespace pod) name)
                                             (pod-store-resources store))
                                    allocation)))))
    (when plan
      (let* ((resources (copy-core-resource-index store))
             (revision (1+ (pod-store-resource-revision store))))
        (dolist (entry plan)
          (let* ((claim (car entry))
                 (object (copy-core-object claim))
                 (metadata (gethash "metadata" object))
                 (status (or (gethash "status" object)
                             (setf (gethash "status" object) (core-object))))
                 (reserved (gethash "reservedFor" status #())))
            (unless (gethash "allocation" status)
              (setf (gethash "allocation" status) (copy-core-object (cdr entry)))
              (unless (find +resource-claim-delete-protection+ (gethash "finalizers" metadata #()) :test #'equal)
                (setf (gethash "finalizers" metadata)
                      (concatenate 'vector (gethash "finalizers" metadata #()) (vector +resource-claim-delete-protection+)))))
            (unless (find (pod-uid pod) reserved :test #'equal
                          :key (lambda (consumer) (gethash "uid" consumer)))
              (setf (gethash "reservedFor" status)
                    (concatenate 'vector reserved
                                 (vector (core-object "resource" "pods" "name" (pod-name pod)
                                                      "uid" (pod-uid pod))))))
            (setf (gethash "resourceVersion" metadata) (write-to-string revision)
                  (gethash (core-resource-key "resourceclaims" (pod-namespace pod)
                                              (gethash "name" metadata)) resources) object)))
        (commit-core-resources store resources revision)))
    t))

(defun persist-pod-assignment (store pod node-name)
  "Assign POD to NODE-NAME, advance its resource version, and persist it."
  (unless (reserve-pod-dra-claims-unlocked store pod (get-node-unlocked store node-name))
    (error "ResourceClaims for ~A/~A changed during scheduling" (pod-namespace pod) (pod-name pod)))
  (when (pod-store-consensus-commit-fn store)
    (setf pod (gr8s.store::store-parse-pod (copy-pod-status-value (pod-to-object pod)))))
  (let* ((object (pod-to-object pod))
         (spec (gethash "spec" object))
         (metadata (gethash "metadata" object))
         (old (pod-published-view store pod))
         (next-version (write-to-string (next-pod-revision-unlocked store))))
    (setf (pod-node-name pod) node-name
          (gethash "nodeName" spec) node-name
          (pod-resource-version pod) next-version
          (pod-status-revision pod) nil
          (gethash "resourceVersion" metadata) next-version)
    (persist-pod store pod)
    (when (pod-store-consensus-commit-fn store) (index-pod store pod))
    (publish-pod-spec-change-unlocked store old pod)
    ;; Assignment changes desired state just as create/update does. Replicate it
    ;; before a follower serves reads or a newly elected leader takes over.
    (note-pod-desired-change store pod)
    pod))

(defun update-node-kubelet-port (store node-name port)
  "Persist the port NODE-NAME's agent serves kubelet endpoints on, which its Node advertises."
  (with-store-lock (store)
    (let ((node (get-node-unlocked store node-name)))
      (when (and node (/= port (node-record-kubelet-port node)))
        (let ((updated (copy-node-record node))
              (old (node-api-object node)))
          (setf (node-record-kubelet-port updated) port)
          (persist-node store updated)
          (setf (node-record-kubelet-port node) port)
          (publish-node-change-unlocked store old node))))))

(defun update-node-agent-info (store node-name version architecture &optional declared-features swap-capacity)
  "Persist the gr8s VERSION, executable ARCHITECTURE and DECLARED-FEATURES (KEP-5328)
NODE-NAME's agent reported on connecting, which its Node advertises. An agent too old to
report them sends the version \"gr8s\", no architecture and no features: it is recorded as
not knowing (NIL) and declaring nothing."
  (let ((version (and (stringp version) (uiop:string-prefix-p "v" version) version))
        (architecture (and (stringp architecture) (plusp (length architecture)) architecture))
        (features (sort (remove-duplicates (remove-if-not (lambda (feature) (and (stringp feature) (plusp (length feature))))
                                                          (copy-list declared-features))
                                           :test #'equal)
                        #'string<)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (when (and node (not (and (equal version (node-record-agent-version node))
                                  (equal architecture (node-record-agent-architecture node))
                                  (equal features (gr8s.model::node-record-declared-features node))
                                  (eql swap-capacity (gr8s.model::node-record-swap-capacity node)))))
          (let ((updated (copy-node-record node))
                (old (node-api-object node)))
            (setf (node-record-agent-version updated) version
                  (node-record-agent-architecture updated) architecture
                  (gr8s.model::node-record-declared-features updated) features
                  (gr8s.model::node-record-swap-capacity updated) swap-capacity)
            (persist-node store updated)
            (setf (node-record-agent-version node) version
                  (node-record-agent-architecture node) architecture
                  (gr8s.model::node-record-declared-features node) features
                  (gr8s.model::node-record-swap-capacity node) swap-capacity)
            (publish-node-change-unlocked store old node)))))))

(defparameter +uninitialized-cloud-taint-key+ "node.cloudprovider.kubernetes.io/uninitialized"
  "The taint a Node registered for an external cloud provider carries until a cloud
   controller manager has initialized it (k8s.io/cloud-provider TaintExternalCloudProvider).")

(defun record-node-cloud-provider (store node-name cloud-provider)
  "When NODE-NAME's agent says CLOUD-PROVIDER \"external\" and the Node never
   registered so before, give it the uninitialized NoSchedule taint, as upstream's
   kubelet does only when it first creates its Node. Never again: once a cloud
   controller manager removes the taint, a reconnect doesn't bring it back. Returns
   T when the taint was added."
  (when (equal cloud-provider "external")
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (when (and node (null (node-record-cloud-provider node)))
          (let ((updated (copy-node-record node))
                (old (node-api-object node))
                (taints (or (gr8s.model::node-record-taints node) #())))
            (setf (node-record-cloud-provider updated) "external"
                  (gr8s.model::node-record-taints updated)
                  (if (find +uninitialized-cloud-taint-key+ taints
                            :key (lambda (taint) (gethash "key" taint)) :test #'equal)
                      taints
                      (concatenate 'vector taints
                                   (vector (core-object "key" +uninitialized-cloud-taint-key+
                                                        "value" "true" "effect" "NoSchedule")))))
            (persist-node store updated)
            (setf (node-record-cloud-provider node) (node-record-cloud-provider updated)
                  (gr8s.model::node-record-taints node) (gr8s.model::node-record-taints updated))
            (publish-node-change-unlocked store old node)
            t))))))

(defun apply-node-registration-taints (store node-name entries)
  "On NODE-NAME's first registration, give it the taints its agent's
   --register-with-taints names (ENTRIES, KEY=VALUE:EFFECT strings), as upstream's
   kubelet does only when it creates its Node; mark the registration done either
   way, so no later one adds taints and one removed since (Cluster API removes
   node.cluster.x-k8s.io/uninitialized) stays removed. Invalid entries are logged
   and skipped: an agent's option parser refuses them first. Returns the taints added."
  (let ((taints (handler-case (gr8s.resources::parse-registration-taints entries)
                  (kubernetes-error (condition)
                    (format *error-output* "~&gr8s: node ~A's registration taints are invalid: ~A~%"
                            node-name (gr8s.model::kubernetes-error-message condition))
                    #()))))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (when (and node (not (gr8s.model::node-record-registration-taints-applied node)))
          (let* ((updated (copy-node-record node))
                 (old (node-api-object node))
                 (existing (or (gr8s.model::node-record-taints node) #()))
                 (added (remove-if (lambda (taint)
                                     (find-if (lambda (have)
                                                (and (equal (gethash "key" have) (gethash "key" taint))
                                                     (equal (gethash "effect" have) (gethash "effect" taint))))
                                              existing))
                                   taints)))
            (setf (gr8s.model::node-record-registration-taints-applied updated) t
                  (gr8s.model::node-record-taints updated) (concatenate 'vector existing added))
            (persist-node store updated)
            (setf (gr8s.model::node-record-registration-taints-applied node) t
                  (gr8s.model::node-record-taints node) (gr8s.model::node-record-taints updated))
            (publish-node-change-unlocked store old node)
            added))))))

(defun record-node-volumes-in-use (store node-name names)
  "Record the attachable volumes NODE-NAME's agent reports mounted (NAMES), as the kubelet
   sets status.volumesInUse, persisting only a change. Returns true when they changed."
  (let ((names (sort (remove-duplicates (copy-list names) :test #'string=) #'string<)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (when (and node (not (equal names (node-record-volumes-in-use node))))
          (let ((updated (copy-node-record node))
                (old (node-api-object node)))
            (setf (node-record-volumes-in-use updated) names)
            (persist-node store updated)
            (setf (node-record-volumes-in-use node) names)
            (publish-node-change-unlocked store old node)
            t))))))

(defun reconcile-node-volumes-attached (store)
  "Keep each Node's status.volumesAttached as upstream's attach/detach controller does: the CSI
volumes a VolumeAttachment for it says are attached, named kubernetes.io/csi/DRIVER^HANDLE, with
the device path the attacher gave (none for CSI). Only a change republishes the Node."
  (let ((attached (make-hash-table :test #'equal)))
    (dolist (attachment (gr8s.resources::list-core-resources store "volumeattachments"))
      (let* ((spec (gethash "spec" attachment (gr8s.resources::core-object)))
             (status (gethash "status" attachment (gr8s.resources::core-object)))
             (source (gethash "source" spec (gr8s.resources::core-object)))
             (pv-name (gethash "persistentVolumeName" source))
             (pv (and (stringp pv-name) (ignore-errors (gr8s.resources::get-core-resource store "persistentvolumes" nil pv-name))))
             (csi (and pv (gethash "csi" (gethash "spec" pv))))
             (handle (cond (csi (gethash "volumeHandle" csi))
                           ((hash-table-p (gethash "inlineVolumeSpec" source))
                            (gethash "volumeHandle" (gethash "csi" (gethash "inlineVolumeSpec" source) (gr8s.resources::core-object)))))))
        (when (and (eq t (gethash "attached" status)) (stringp handle) (stringp (gethash "nodeName" spec)))
          (push (list (gr8s.resources::csi-unique-volume-name (gethash "attacher" spec) handle) "")
                (gethash (gethash "nodeName" spec) attached)))))
    (with-store-lock (store)
      (loop for node being the hash-values of (pod-store-nodes store)
            for wanted = (sort (remove-duplicates (gethash (node-record-name node) attached) :test #'equal)
                               #'string< :key #'first)
            unless (equal wanted (gr8s.model::node-record-volumes-attached node))
              do (let ((old (node-api-object node)))
                   (setf (gr8s.model::node-record-volumes-attached node) wanted)
                   (publish-node-change-unlocked store old node))))))

(defun record-node-provider-id (store node-name provider-id)
  "Persist the PROVIDER-ID NODE-NAME's agent reported, if the Node has none yet. A
   Node's providerID is set once: a different one reported later is ignored, as
   upstream's kubelet never changes it, and logged. Returns the Node's providerID."
  (let ((provider-id (and (stringp provider-id) (plusp (length provider-id)) provider-id)))
    (with-store-lock (store)
      (let ((node (get-node-unlocked store node-name)))
        (when node
          (let ((current (node-record-provider-id node)))
            (cond ((or (null provider-id) (equal provider-id current)))
                  (current
                   (format *error-output* "~&gr8s: node ~A reports providerID ~A but has ~A; keeping it~%"
                           node-name provider-id current))
                  (t
                   (let ((updated (copy-node-record node))
                         (old (node-api-object node)))
                     (setf (node-record-provider-id updated) provider-id)
                     (persist-node store updated)
                     (setf (node-record-provider-id node) provider-id)
                     (publish-node-change-unlocked store old node)))))
          (node-record-provider-id node))))))

(defun record-node-certificate-issuer (store node-name fingerprint)
  "Persist the CA fingerprint proven by NODE-NAME's authenticated session."
  (with-store-lock (store)
    (let ((node (get-node-unlocked store node-name)))
      (unless node (node-conflict "Node ~A is not registered" node-name))
      (unless (equal fingerprint (node-record-certificate-issuer-fingerprint node))
        (let ((updated (copy-node-record node)))
          (setf (node-record-certificate-issuer-fingerprint updated) fingerprint)
          (persist-node store updated)
          (setf (node-record-certificate-issuer-fingerprint node) fingerprint)
          ;; This evidence must survive HA failover before offline finalization.
          (note-node-state-change store node))))
  fingerprint))

(defun update-node-capacity (store node-name capacity &key allocatable)
  "Persist the quantities NODE-NAME's agent measured, leaving a missing report unchanged."
  (with-store-lock (store)
    (let ((node (get-node-unlocked store node-name)))
      (when (and node capacity (plusp (hash-table-count capacity))
                 (or (not (equalp capacity (node-record-capacity node)))
                     (and allocatable (not (equalp allocatable (node-record-allocatable node))))))
        (let ((updated (copy-node-record node))
              (old (node-api-object node)))
          (setf (node-record-capacity updated) capacity)
          (when allocatable (setf (node-record-allocatable updated) allocatable))
          (persist-node store updated)
          (setf (node-record-capacity node) capacity)
          (when allocatable (setf (node-record-allocatable node) allocatable))
          (publish-node-change-unlocked store old node))))))

(defun update-node-extended-resources (store node-name resources &key merge)
  "Replace the extended resources NODE-NAME advertises to the scheduler."
  (with-store-lock (store)
    (let* ((node (or (get-node-unlocked store node-name)
                     (gr8s.model:resource-not-found-error "nodes" node-name)))
           (updated (copy-node-record node))
           (old (node-api-object node)))
      (when merge
        (let ((combined (copy-core-object (or (node-record-extended-resources node) (core-object)))))
          (maphash (lambda (name value) (setf (gethash name combined) value)) resources)
          (setf resources combined)))
      (when (equalp resources (node-record-extended-resources node))
        (return-from update-node-extended-resources node))
      (setf (node-record-extended-resources updated) resources)
      (persist-node store updated)
      (setf (node-record-extended-resources node) resources)
      (publish-node-change-unlocked store old node))))

(defvar *node-resource-scores* nil
  "Each node's resource score in one scheduling attempt, by name: a sort compares a
node many times, and a score walks every Pod.")

(defun node-resource-score (store pod node)
  (let ((cache *node-resource-scores*))
    (if cache
        (or (gethash (node-record-name node) cache)
            (setf (gethash (node-record-name node) cache)
                  (gr8s.resources::node-resource-score-unlocked store pod node)))
        (gr8s.resources::node-resource-score-unlocked store pod node))))

(defun normalize-node-scores (raw &key reverse)
  "Scale RAW, a list of non-negative integer scores, to 0..100 as upstream's
DefaultNormalizeScore does: proportionally to the highest, or with REVERSE the highest
scoring 0 and a node of none 100. All zero stays 0, or 100 with REVERSE."
  (let ((top (reduce #'max raw :initial-value 0)))
    (mapcar (lambda (score)
              (let ((scaled (if (zerop top) 0 (floor (* 100 score) top))))
                (if reverse (- 100 scaled) scaled)))
            raw)))

(defun normalize-affinity-scores (raw)
  "Scale RAW, signed inter-Pod affinity sums, to 0..100 between the lowest and the highest,
as upstream's InterPodAffinity NormalizeScore does."
  (let ((low (reduce #'min raw)) (high (reduce #'max raw)))
    (mapcar (lambda (score) (if (> high low) (floor (* 100 (- score low)) (- high low)) 0)) raw)))

(defun normalize-spread-scores (raw)
  "Scale RAW, topology spread penalties (lower is better), as upstream's PodTopologySpread
NormalizeScore does: 100 * (max + min - score) / max, a node lacking a key scoring 0."
  (let* ((counted (remove most-positive-double-float raw))
         (low (if counted (reduce #'min counted) 0)) (high (if counted (reduce #'max counted) 0)))
    (mapcar (lambda (score)
              (cond ((eql score most-positive-double-float) 0)
                    ((zerop high) 100)
                    (t (floor (* 100 (- (+ high low) score)) high))))
            raw)))

(defun rank-fitting-nodes (store pod nodes)
  "Return NODES, all of which fit POD, best first, scored as upstream's default profile does:
each plugin's score normalized to 0..100 and weighted, TaintToleration (PreferNoSchedule
taints) 3, NodeAffinity, InterPodAffinity and PodTopologySpread 2, and the resource scores
(least allocated plus balanced allocation) 1, then summed. Ties go to the node of fewest Pods,
then a stable name, where upstream picks one at random. Comparing the scores in a fixed order
let a weight-1 affinity preference outweigh a node's being nearly full."
  (when nodes
    (let* ((spec (gethash "spec" (pod-to-object pod)))
           (taints (normalize-node-scores
                    (mapcar (lambda (node) (gr8s.resources::spec-intolerable-prefer-no-schedule-count spec node)) nodes)
                    :reverse t))
           (node-affinity (normalize-node-scores (mapcar (lambda (node) (pod-node-preference-score pod node)) nodes)))
           (pod-affinity (normalize-affinity-scores
                          (mapcar (lambda (node) (pod-affinity-preference-score-unlocked store pod node)) nodes)))
           (spread (multiple-value-bind (constraints system)
                       (gr8s.resources::pod-scoring-spread-constraints-unlocked store pod)
                     (normalize-spread-scores
                      (mapcar (lambda (node)
                                (let ((penalty (pod-topology-spread-penalty-unlocked store pod node constraints system)))
                                  (if (eql penalty most-positive-double-float) penalty (round penalty))))
                              nodes))))
           (scored (loop for node in nodes
                         for taint in taints for na in node-affinity for pa in pod-affinity for ts in spread
                         collect (list node
                                       (+ (* 3 taint) (* 2 na) (* 2 pa) (* 2 ts) (node-resource-score store pod node))
                                       (assigned-nonterminal-pod-count store (node-record-name node))))))
      (mapcar #'first
              (sort scored (lambda (left right)
                             (destructuring-bind (left-node left-score left-count) left
                               (destructuring-bind (right-node right-score right-count) right
                                 (cond ((/= left-score right-score) (> left-score right-score))
                                       ((/= left-count right-count) (< left-count right-count))
                                       (t (string< (node-record-name left-node) (node-record-name right-node))))))))))))

(defparameter +failed-scheduling-event-interval+ 30
  "Seconds between repeats of one Pod's FailedScheduling Event while its reason is unchanged.")

(defun record-pod-scheduling-event (store pod type reason message)
  "Record the scheduler's Event about POD, counting repeats of the same reason."
  (handler-case
      (let* ((name (concatenate 'string (pod-name pod) "."
                                (string-downcase
                                 (subseq (octets-to-hex
                                          (ironclad:digest-sequence
                                           :sha256 (trivial-utf-8:string-to-utf-8-bytes
                                                    (format nil "~A/~A" (pod-uid pod) reason))))
                                         0 16))))
             (now (current-timestamp))
             (existing (handler-case (get-core-resource store "events" (pod-namespace pod) name)
                         (kubernetes-error (condition)
                           (unless (= 404 (kubernetes-error-status-code condition)) (error condition))
                           nil))))
        (if existing
            (update-core-resource store "events" (pod-namespace pod) name
              (lambda (old)
                (setf (gethash "count" old) (1+ (gethash "count" old 1))
                      (gethash "lastTimestamp" old) now
                      (gethash "message" old) message)
                old))
            (create-core-resource store "events"
              (core-object "apiVersion" "v1" "kind" "Event" "metadata" (core-object "name" name)
                           "involvedObject" (core-object "apiVersion" "v1" "kind" "Pod" "namespace" (pod-namespace pod)
                                                         "name" (pod-name pod) "uid" (pod-uid pod))
                           "reason" reason "message" message "type" type "count" 1
                           "firstTimestamp" now "lastTimestamp" now
                           "source" (core-object "component" "default-scheduler")
                           "reportingComponent" "default-scheduler" "reportingInstance" "default-scheduler")
              (pod-namespace pod))))
    (error (condition)
      (format *error-output* "gr8s scheduling Event for ~A/~A failed: ~A~%" (pod-namespace pod) (pod-name pod) condition))))

(defun note-pod-unschedulable (store pod)
  "Tell the Pod's owner why it cannot be placed, when the reason is new or a while has passed."
  (let* ((message (with-store-lock (store) (pod-unschedulable-message store pod)))
         (now (get-universal-time))
         (last (with-store-lock (store) (gethash (pod-uid pod) (pod-store-scheduling-notes store)))))
    (unless (and last (equal message (car last)) (< (- now (cdr last)) +failed-scheduling-event-interval+))
      (with-store-lock (store)
        (setf (gethash (pod-uid pod) (pod-store-scheduling-notes store)) (cons message now)))
      (record-pod-scheduling-event store pod "Warning" "FailedScheduling" message))))

(defun %schedule-pod (store pod)
  "Return POD's selected node, or preempt lower-priority Pods when no placeable node fits it.
Each call for an unbound Pod is a scheduling attempt, measured as kube-scheduler measures one."
  (let ((node nil) (victims nil) (started (get-internal-real-time)) (algorithm nil))
    (with-store-lock (store)
      (let ((requested-node (pod-node-name pod)))
        (when requested-node
          (return-from %schedule-pod (get-node-unlocked store requested-node)))
        ;; As kube-scheduler does, leave a Pod naming another scheduler for that one to bind.
        (unless (and (pod-for-this-scheduler-p pod) (not (pod-scheduling-gated-p pod)))
          (return-from %schedule-pod nil)))
      (let* ((placeable (loop for candidate being the hash-values of (pod-store-nodes store)
                              when (pod-node-placeable-p store pod candidate) collect candidate))
             (fitting (remove-if-not (lambda (candidate) (pod-fits-node-unlocked store pod candidate)) placeable)))
        (setf node (or
                    ;; As upstream (KEP-1923): a Pod that preempted others for its nominated node goes
                    ;; there once it fits, rather than wherever scoring now prefers, or its victims
                    ;; were evicted for nothing.
                    (let ((nominated (gethash (pod-uid pod) (pod-store-nominated-nodes store))))
                      (and nominated (find nominated fitting :key #'node-record-name :test #'equal)))
                    (let ((*node-resource-scores* (make-hash-table :test #'equal))
                          (gr8s.resources::*topology-spread-counts-cache* (make-hash-table :test #'eq)))
                      ;; Its defvar is in a file compiled after this one.
                      (declare (special gr8s.resources::*topology-spread-counts-cache*))
                      (first (rank-fitting-nodes store pod fitting))))
              algorithm (/ (- (get-internal-real-time) started) internal-time-units-per-second))
        (if node
            (progn
              (remhash (pod-uid pod) (pod-store-nominated-nodes store))
              (persist-pod-assignment store pod (node-record-name node)))
            (let ((plan (choose-preemption-unlocked
                         store pod (loop for candidate being the hash-values of (pod-store-nodes store)
                                         when (gr8s.resources::node-preemptable-p store pod candidate) collect candidate))))
              (cond (plan
                     (setf victims (cdr plan)
                           (gethash (pod-uid pod) (pod-store-nominated-nodes store)) (node-record-name (car plan))))
                    ;; As upstream, a Pod still waiting for its victims keeps its nomination, while
                    ;; one whose preemption now finds nothing gives it up, so its reservation stops
                    ;; holding room against Pods of its own priority.
                    ((not (pod-awaiting-preemption-p store pod))
                     (remhash (pod-uid pod) (pod-store-nominated-nodes store))))))))
    (ignore-errors
     (note-scheduling-attempt (pod-uid pod)
                              (ignore-errors (pod-deletion-time (table-get (pod-to-object pod) "metadata" "creationTimestamp")))
                              (if node "scheduled" "unschedulable")
                              (/ (- (get-internal-real-time) started) internal-time-units-per-second)
                              (and node algorithm)))
    ;; Deletion takes the store lock itself and is retried by reconciliation.
    (dolist (victim victims)
      (unless (deletion-requested-p victim) (preempt-pod store victim)))
    (if node
        (progn
          (with-store-lock (store) (remhash (pod-uid pod) (pod-store-scheduling-notes store)))
          (record-pod-scheduling-event store pod "Normal" "Scheduled"
                                       (format nil "Successfully assigned ~A/~A to ~A" (pod-namespace pod) (pod-name pod)
                                               (node-record-name node))))
        (note-pod-unschedulable store pod))
    node))

(defun update-pod-observed-phase (store pod phase)
  "Record the agent-observed PHASE for POD."
  (let ((status (make-hash-table :test #'equal)))
    (setf (gethash "phase" status) phase)
    (save-pod-observation store pod status)))

(defun update-pod-observed-status (store pod status)
  "Record POD's complete observed STATUS and its derived phase."
  (save-pod-observation store pod status))

(defun pod-observed-status (store pod)
  "Return the latest agent-observed status object for POD, if any."
  (with-store-lock (store)
    (gethash (pod-uid pod) (pod-store-pod-observed-statuses store))))

(defun pod-scheduling-phase (store pod)
  "Derive POD's API phase from assignment, node readiness, and observation."
  (with-store-lock (store)
    (let* ((node-name (pod-node-name pod))
           (node (and node-name (get-node-unlocked store node-name))))
      (cond
        ((null node) "Pending")
        ((not (node-record-ready-p node)) "Unknown")
        (t (or (gethash (pod-uid pod) (pod-store-pod-observed-phases store))
               "Pending"))))))

(defun pod-observed-resource-version (store pod)
  "Return the resource version actually acknowledged in the agent observation."
  (with-store-lock (store)
    (gethash (pod-uid pod) (pod-store-pod-observed-resource-versions store) "")))
