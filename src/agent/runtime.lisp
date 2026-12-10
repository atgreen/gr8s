;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; The node agent's runtime: gr8s's kubelet-equivalent that runs one Node's assigned
;;;; Pods and reports their observed status back to the control plane.
;;;;
;;;; A NODE-RUNTIME owns the agent's lifecycle on a single node -- its threads, its
;;;; local desired-state store, the container runtime, IPAM and the VXLAN overlay --
;;;; and turns control-plane snapshots into reality: it installs assigned Pods, applies
;;;; the node's network and its Service/NetworkPolicy/Gateway dataplane, and streams
;;;; back observed status and endpoint telemetry. Two invariants run through the file.
;;;; First, snapshot application is revision-fenced: RECEIVED-REVISION together with the
;;;; arrival and apply locks ensure an obsolete snapshot can neither create a Pod nor
;;;; acknowledge a revision, so a slow apply racing a newer one does no harm. Second,
;;;; deletion intent is made durable before any CRI call and a withdrawal is only
;;;; acknowledged once it cannot be lost, so a crash never resurrects a Pod the server
;;;; has withdrawn. The dataplane convergences (Service LB, node ports, NetworkPolicy,
;;;; Gateway, host ports) are deliberately fail-soft: a transient error is logged, not
;;;; allowed to abort the rest of a snapshot. Node operations -- logs, metrics, volume
;;;; reclaim, port-forward and interactive exec/attach -- are dispatched here, with
;;;; exec/attach streamed on their own threads through the runtime's streaming server
;;;; so one session's reader is never held by a running command.

(in-package #:gr8s.agent)

(defstruct (node-runtime (:constructor %make-node-runtime))
  state-directory
  (node-name nil)   ; the Node this agent runs, for Service traffic policies
  (cluster-ca-path nil) ; the agent's ca.crt: the cluster CA, the registry's upstream trust
  (node-id "")     ; accepted durable ServerHello identity, fences node replacement
  runtime
  manager
  dynamic-resource-manager
  device-plugin-manager
  resource-manager
  pod-resources-server
  dns-forward-rules
  dns-serve-zones                       ; external zones served authoritatively (podster-iga)
  network
  network-reconciler
  ;; Authenticated WireGuard endpoint observations and last-known-good choices.
  wireguard-path-state
  wireguard-path-state-path
  wireguard-path-telemetry
  ;; (Pod CIDR, interface, UDP port) admitted to firewalld during this process
  ;; lifetime. Cached snapshots repeat the same network, so do not spawn
  ;; firewall-cmd for each one; retaining all three fields also makes a backend
  ;; transition withdraw the rules it supersedes.
  overlay-firewall-identity
  ;; The applied Pod->remote-node-InternalIP nft masquerade identity (podster-v7c);
  ;; nil until applied. Re-applied when the Pod CIDRs or peer underlay set change.
  overlay-snat-identity
  pod-egress-snat-identity
  ipam
  cni-operations
  ;; Durable endpoints created by an operator-owned primary CNI before the
  ;; optional gr8s policy plugin. Keyed by (container-id . interface-name).
  (external-cni-endpoints (make-hash-table :test #'equal))
  (external-cni-endpoints-lock (bt:make-lock "gr8s external CNI endpoints"))
  (observed-statuses (make-hash-table :test #'equal))
  (assigned-versions (make-hash-table :test #'equal))
  (observed-lock (bt:make-lock "gr8s node observations"))
  (network-lock (bt:make-lock "gr8s node network"))
  store
  reconciler
  worker
  thread
  error
  (state :stopped)
  (stop-requested nil)
  (operations (make-hash-table :test #'equal))
  (operations-lock (bt:make-lock "gr8s node runtime operations"))
  (reclaim-queue (make-volume-reclaim-queue))
  ;; The internal real time at which to look next for container logs to rotate.
  (next-log-rotation 0)
  ;; Internal real time before which orphaned Pod volumes are not looked for again.
  (next-orphaned-volume-cleanup 0)
  ;; Internal real time before which the worker's periodic network repair is not due again.
  (next-network-repair 0)
  ;; The thread watching rtnetlink for events that make that repair due at once.
  network-monitor
  (lock (bt:make-lock "gr8s node runtime"))
  (state-changed (bt:make-condition-variable :name "gr8s node runtime state"))
  (apply-lock (bt:make-lock "gr8s node snapshot application"))
  (received-revision -1)
  ;; Pod UID to (resourceVersion . deleting) as the snapshot at RECEIVED-REVISION assigns it.
  (received-assignments (make-hash-table :test #'equal))
  applied-snapshot
  full-snapshot-applied-at
  ;; Since when (internal real time) every snapshot application has been
  ;; superseded before reaching every assigned Pod, and when that was last
  ;; reported; both NIL once one reaches them all (podster-1n03).
  pod-pass-superseded-since
  pod-pass-stall-reported-at
  discovery-resources
  discovery-cache
  gateway-base-revision
  (gateway-config-revision 0)
  gateway-view-store
  (gateway-synchronized-p nil)
  (arrival-lock (bt:make-lock "gr8s node snapshot arrival"))
  ;; In-kernel ClusterIP socket load balancer, owned by the agent (which holds
  ;; the bpffs and the Pod cgroups). NIL when unavailable (falls back to the
  ;; control-plane userspace proxy).
  service-lb
  service-lb-controller
  flow-collector                        ; this node's flow events (podster-e9a)
  (service-risk-ready-revision nil) ; current snapshot's local v2 risk map was read back
  (service-selection-ready-revision nil) ; grant-matched Service tables converged
  (service-selection-grant-digest nil) ; last fully approved selection in this agent process
  ;; Listening host ports by (ip . port); see pod-host-ports.lisp.
  (host-port-forwarders (make-hash-table :test #'equal))
  ;; Listening Service node ports by (protocol ip . port), likewise.
  (node-port-forwarders (make-hash-table :test #'equal))
  (health-check-servers (make-hash-table))
  ;; kube-proxy's node-wide /healthz and /livez (KEP-3836), started with the first
  ;; convergence; :off when its port couldn't be had.
  (proxy-health-server nil)
  ;; Gateway API L7 proxy listeners, reconciled from stored Gateway/HTTPRoute
  ;; objects. NIL until the first reconcile creates it.
  gateway-controller
  ;; sk_lookup attachment that exposes loopback Gateway/Ingress listeners on
  ;; their destination ports without opening host-wide listening sockets.
  gateway-steering
  ;; The node egress proxy for captured Pods (podster-wv1w.2), its sk_lookup
  ;; steering, and the policy it decides by: (ip-map specs cluster-policies), as
  ;; the last convergence resolved them.
  egress-proxy egress-steering egress-dns-gate (egress-view nil)
  ;; The agent a SigningKey's Pods sign through (podster-0ii.4).
  signing-agent
  ;; Tokens an OAuth refresh through the proxy returned (podster-kn03), by (namespace
  ;; secret key) -> (value . the values it replaced): the node uses them while the
  ;; Secret still holds one of those, so until it holds them or another node's
  ;; refresh's (podster-g67m).
  (credential-overrides (make-hash-table :test #'equal))
  ;; The refreshes not yet seen in their Secret, by (namespace secret), each a
  ;; PENDING-ROTATION the agent sends again until it is (podster-g67m).
  (credential-rotations (make-hash-table :test #'equal))
  (credential-overrides-lock (bt:make-lock "gr8s credential overrides")))

(defun node-runtime-credential (node-runtime secret key)
  "The credential SECRET (a Secret object) holds under KEY, unless a refresh through the
proxy replaced it since: then the node's newer copy, while the Secret still holds the
value it replaced. The provider has spent that one, so using it again would revoke the
login (podster-g67m)."
  (let* ((metadata (gethash "metadata" secret))
         (stored (gr8s.network::secret-credential secret key))
         (entry (bt:with-lock-held ((node-runtime-credential-overrides-lock node-runtime))
                  (gethash (list (gethash "namespace" metadata) (gethash "name" metadata) key)
                           (node-runtime-credential-overrides node-runtime)))))
    (if (and entry (member stored (cdr entry) :test #'equal))
        (car entry)
        stored)))

(defstruct pending-rotation
  pod-namespace pod-name
  tokens          ; alist of Secret key -> the new value
  replaced        ; alist of Secret key -> the values it replaced, all spent
  since           ; universal time of the refresh
  (sent-at 0)      ; when the agent last sent it
  (reported-at 0)) ; when the agent last said it was still unsaved

(defparameter *credential-rotation-resend-seconds* 5
  "How long the agent waits for a sent refresh to show in its Secret before sending again.")

(defparameter *credential-rotation-report-seconds* 60
  "How often the agent says a refresh is still not in its Secret.")

(defun note-refreshed-credentials (node-runtime pod-namespace pod-name secret tokens)
  "Keep TOKENS, an alist of Secret key -> value an OAuth refresh returned, for SECRET,
and send them to the server to replace the Secret's, for the Pod POD-NAMESPACE/POD-NAME
that refreshed. The provider has already retired the tokens they replace, so until the
Secret holds them they are the login's only copy: the agent sends them again each tick
until it does (podster-g67m)."
  (let* ((metadata (gethash "metadata" secret))
         (namespace (gethash "namespace" metadata)) (name (gethash "name" metadata))
         (overrides (node-runtime-credential-overrides node-runtime)))
    (bt:with-lock-held ((node-runtime-credential-overrides-lock node-runtime))
      ;; A refresh before the last one was saved replaces that one's tokens too.
      (let ((replaced (loop for (key) in tokens
                            for entry = (gethash (list namespace name key) overrides)
                            collect (list* key (gr8s.network::secret-credential secret key)
                                           (and entry (cons (car entry) (cdr entry)))))))
        (loop for (key . value) in tokens
              do (setf (gethash (list namespace name key) overrides)
                       (cons value (cdr (assoc key replaced :test #'equal)))))
        (setf (gethash (list namespace name) (node-runtime-credential-rotations node-runtime))
              (make-pending-rotation :pod-namespace pod-namespace :pod-name pod-name :tokens tokens
                                     :replaced replaced :since (get-universal-time)))))
    (format *error-output* "gr8s: Pod ~A/~A refreshed the credentials of ~A/~A; saving them~%"
            pod-namespace pod-name namespace name)
    (send-credential-rotations node-runtime :report nil)))

(defun pending-rotation-state (rotation secret)
  "Where ROTATION stands against SECRET as this node last saw it: :saved when it holds
the new tokens, :superseded when another node's refresh's, :pending while ones they
replaced."
  (cond ((loop for (key . value) in (pending-rotation-tokens rotation)
               always (equal value (gr8s.network::secret-credential secret key)))
         :saved)
        ((loop for (key . value) in (pending-rotation-tokens rotation)
               thereis (let ((stored (gr8s.network::secret-credential secret key)))
                         (not (or (equal stored value)
                                  (member stored (cdr (assoc key (pending-rotation-replaced rotation)
                                                             :test #'equal))
                                          :test #'equal)))))
         :superseded)
        (t :pending)))

(defun send-credential-rotations (node-runtime &key (report t) (now (get-universal-time)))
  "Settle each refresh not yet seen in its Secret: forget it once the Secret holds it
or a later refresh's tokens, else send it to the server again (podster-g67m). With
REPORT, say every *CREDENTIAL-ROTATION-REPORT-SECONDS* why one is still unsaved."
  (let ((store (node-runtime-store node-runtime))
        (sender (credential-rotation-sender (node-runtime-node-name node-runtime)))
        (rotations (bt:with-lock-held ((node-runtime-credential-overrides-lock node-runtime))
                     (loop for key being the hash-keys of (node-runtime-credential-rotations node-runtime)
                             using (hash-value rotation)
                           collect (cons key rotation)))))
    (loop for ((namespace name) . rotation) in rotations
          for secret = (ignore-errors (gr8s.resources::get-core-resource store "secrets" namespace name))
          for state = (if secret (pending-rotation-state rotation secret) :gone)
          for pod = (ignore-errors (get-pod store (pending-rotation-pod-namespace rotation)
                                            (pending-rotation-pod-name rotation)))
          do (flet ((settle (message)
                      (bt:with-lock-held ((node-runtime-credential-overrides-lock node-runtime))
                        (when (eq rotation (gethash (list namespace name)
                                                    (node-runtime-credential-rotations node-runtime)))
                          (remhash (list namespace name) (node-runtime-credential-rotations node-runtime))))
                      (format *error-output* "gr8s: the refreshed credentials of ~A/~A ~A~%" namespace name message))
                    (unsaved (why)
                      (when (and report (>= (- now (pending-rotation-reported-at rotation))
                                            *credential-rotation-report-seconds*))
                        (setf (pending-rotation-reported-at rotation) now)
                        (format *error-output* "gr8s: the refreshed credentials of ~A/~A are still not saved after ~Ds (~A); this node holds the only copy~%"
                                namespace name (- now (pending-rotation-since rotation)) why))))
               (case state
                 (:saved (settle "are saved"))
                 (:superseded (settle "were replaced by a later refresh"))
                 (:gone (settle "have no Secret any more"))
                 (t
                  (cond ((null pod) (unsaved (format nil "Pod ~A/~A, which refreshed them, is gone"
                                                     (pending-rotation-pod-namespace rotation)
                                                     (pending-rotation-pod-name rotation))))
                        ((null sender) (unsaved "no session to the control plane"))
                        ((< (- now (pending-rotation-sent-at rotation)) *credential-rotation-resend-seconds*)
                         (unsaved "sent; the server has not written them"))
                        (t
                         (setf (pending-rotation-sent-at rotation) now)
                         ;; A protobuf map is an alist here, as TOKENS already is.
                         (handler-case
                             (progn
                               (funcall sender (make-instance 'gr8s.node.v1::credential-rotation
                                                              :namespace namespace :secret-name name
                                                              :pod-name (pending-rotation-pod-name rotation)
                                                              :pod-uid (pod-uid pod)
                                                              :tokens (pending-rotation-tokens rotation)))
                               (unsaved "sent; the server has not written them"))
                           (error (condition)
                             (unsaved (format nil "sending failed: ~A" condition))))))))))))

(defun node-runtime-pod-pids (node-runtime namespace name)
  "The processes of the Pod NAMESPACE/NAME on this node: those in its containers'
cgroups, which an exec into a container joins. NIL when none can be read."
  (let* ((store (node-runtime-store node-runtime))
         (pod (ignore-errors (get-pod store namespace name)))
         (status (and pod (gr8s.controllers::pod-observed-status store pod))))
    (loop for container across (if (hash-table-p status) (gethash "containerStatuses" status #()) #())
          for id = (let ((full (gethash "containerID" container "")))
                     (subseq full (let ((at (search "://" full))) (if at (+ at 3) 0))))
          for directory = (and (plusp (length id)) (ignore-errors (gr8s.kubelet::find-container-cgroup id)))
          for procs = (and directory
                           (ignore-errors
                            (uiop:read-file-string
                             (format nil "~A~A/cgroup.procs" gr8s.kubelet::*cgroup-root* (string-left-trim "/" directory)))))
          append (loop for line in (and procs (uiop:split-string procs :separator '(#\Newline)))
                       for pid = (parse-integer line :junk-allowed t)
                       when pid collect pid))))

(defun gr8-sandbox-program-path (path)
  "PATH, a gr8 sandbox's program as the node reads it, as the sandbox sees it: the
sandbox runs in the host's / mounted at /host in its Pod, which the node's view of
/proc/PID/exe shows."
  (if (and (> (length path) 6) (string= "/host/" path :end2 6)) (subseq path 5) path))

(defparameter *gr8-run-profile-wait-seconds* 5
  "How long a gr8 sandbox's connection waits for the run's own SandboxProfile to reach
this node before it is refused (podster-1npq).")

(defun node-runtime-sandbox-profiles (node-runtime pod sandbox-profiles namespace-labels)
  "SANDBOX-PROFILES, from the egress view, or once gr8 sandbox POD awaits its run's own
profile (podster-1npq), the store's as they arrive, for up to
*GR8-RUN-PROFILE-WAIT-SECONDS*. The view is as old as the last convergence; a run's
first connection can come sooner."
  (if (not (gr8s.network::gr8-sandbox-awaited-profile pod sandbox-profiles namespace-labels))
      sandbox-profiles
      (loop with deadline = (+ (get-internal-real-time)
                               (* *gr8-run-profile-wait-seconds* internal-time-units-per-second))
            for current = (or (ignore-errors (list-core-resources (node-runtime-store node-runtime) "sandboxprofiles"))
                              sandbox-profiles)
            when (or (not (gr8s.network::gr8-sandbox-awaited-profile pod current namespace-labels))
                     (>= (get-internal-real-time) deadline))
              return current
            do (sleep 0.1))))

(defun node-runtime-registry-service (node-runtime)
  "The Service the cluster's administrator labelled as its image registry
(podster-zouh), as this node's store has it; NIL when none."
  (gr8s.network::cluster-registry-service
   (ignore-errors (list-core-resources (node-runtime-store node-runtime) "services"))))

(defun node-runtime-fixed-name (node-runtime name)
  "(values address fixed-p) for NAME, when it is a name this node answers itself rather
than a resolver: the in-cluster API (podster-1prn), and the cluster's registry
(podster-zouh) and S3 service (podster-0z5p), each at its Service's ClusterIP as the
store has it now, or no address when there is none."
  (cond ((equal name gr8s.network::+gr8-run-api-host+)
         (values gr8s.network::+gr8-run-api-address+ t))
        ((equal name gr8s.network::+gr8-run-registry-host+)
         (values (gr8s.network::cluster-registry-address (node-runtime-registry-service node-runtime)) t))
        ((equal name gr8s.network::+gr8-run-s3-host+)
         (values (gr8s.network::cluster-registry-address
                  (gr8s.network::cluster-s3-service
                   (ignore-errors (list-core-resources (node-runtime-store node-runtime) "services"))))
                 t))
        (t (values nil nil))))

(defun node-runtime-cluster-ca-certificates (node-runtime)
  "The cluster CA's certificates from the agent's ca.crt; NIL when it can't be read."
  (let* ((path (node-runtime-cluster-ca-path node-runtime))
         (pem (and path (ignore-errors (uiop:read-file-string path)))))
    (and (stringp pem) (plusp (length pem))
         (ignore-errors (gr8s.kube-client::parse-pem-certificates pem)))))

(defun node-runtime-cluster-upstream (node-runtime peer host)
  "(values a name and the certificates to verify HOST's upstream by) for HOST a name the
node pins inside the cluster; else NIL, and the system's roots verify HOST. For the gr8
run's sandbox at PEER reaching +GR8-RUN-API-HOST+ (podster-1prn), the API server's name
and the cluster CA from the run's credential Secret. For +GR8-RUN-REGISTRY-HOST+
(podster-zouh), the registry Service's server name and the cluster CA the agent holds."
  (let ((host (string-downcase host)))
    (cond
      ((equal host gr8s.network::+gr8-run-api-host+)
       (let* ((ip-map (first (node-runtime-egress-view node-runtime)))
              (pod (and ip-map (gethash peer ip-map)))
              ;; Qualified, as the injector's is (podster-sxfe): unqualified it signalled
              ;; UNDEFINED-FUNCTION, which IGNORE-ERRORS made "no Secret".
              (secret (and pod (ignore-errors
                                (gr8s.resources::get-core-resource
                                 (node-runtime-store node-runtime) "secrets"
                                 (gr8s.network::np-pod-namespace pod)
                                 (concatenate 'string (gr8s.network::np-pod-name pod) "-cluster")))))
              (pem (and secret (ignore-errors (gr8s.network::secret-credential secret "ca.crt"))))
              (certificates (and (stringp pem) (plusp (length pem))
                                 (ignore-errors (gr8s.kube-client::parse-pem-certificates pem)))))
         (when certificates
           (values gr8s.network::+gr8-run-api-server-name+ certificates))))
      ((equal host gr8s.network::+gr8-run-registry-host+)
       ;; Never the system's roots: with no registry Service or no CA, the name comes
       ;; without certificates and the proxy refuses the connection.
       (let ((service (node-runtime-registry-service node-runtime)))
         (values (if service (gr8s.network::cluster-registry-server-name service) host)
                 (and service (node-runtime-cluster-ca-certificates node-runtime)))))
      ;; The S3 service is plain HTTP (podster-0z5p): over TLS, no certificates, so the
      ;; proxy refuses it rather than trust the system's roots for a name of its own.
      ((equal host gr8s.network::+gr8-run-s3-host+)
       (values host nil)))))

(defun node-runtime-binary-verdict (node-runtime peer peer-port host)
  "Whether the program in the Pod at PEER that opened the connection from PEER-PORT may
reach HOST (podster-wv1w.13). Returns (values allowed-p reason executables enforcement)
for a gr8 sandbox, its programs nearest first; T for any other Pod."
  (destructuring-bind (&optional ip-map specs cluster-policies profiles sandbox-profiles namespace-labels)
      (node-runtime-egress-view node-runtime)
    (declare (ignore specs cluster-policies profiles))
    (let ((pod (and ip-map (gethash peer ip-map))))
      (when (and pod peer-port (gr8s.network::gr8-sandbox-pod-p pod))
        (setf sandbox-profiles (node-runtime-sandbox-profiles node-runtime pod sandbox-profiles namespace-labels)))
      (if (not (and pod peer-port (gr8s.network::gr8-sandbox-pod-p pod)))
          t
          (let ((executables (mapcar #'gr8-sandbox-program-path
                                     (gr8s.network::connection-executables
                                      (node-runtime-pod-pids node-runtime (gr8s.network::np-pod-namespace pod)
                                                             (gr8s.network::np-pod-name pod))
                                      peer peer-port))))
            (multiple-value-bind (allowed reason)
                (gr8s.network::gr8-sandbox-binary-verdict pod sandbox-profiles host executables namespace-labels)
              (values allowed reason executables
                      (gr8s.network::gr8-sandbox-enforcement pod sandbox-profiles namespace-labels))))))))

(defun node-runtime-client-certificate (node-runtime peer host)
  "The client certificate a SecurityProfile selecting the Pod at PEER presents to HOST
(podster-wv1w.32): (values chain key), :unavailable when its Secret is missing or
unreadable, which refuses the connection, or NIL when none does."
  (destructuring-bind (&optional ip-map specs cluster-policies profiles &rest more)
      (node-runtime-egress-view node-runtime)
    (declare (ignore specs cluster-policies more))
    (let* ((pod (and ip-map (gethash peer ip-map)))
           (rule (and pod (gr8s.network::client-certificate-rule
                           (gr8s.network::pod-injection-rules pod profiles) host))))
      (when rule
        (let ((secret (ignore-errors
                       (gr8s.resources::get-core-resource
                        (node-runtime-store node-runtime) "secrets" (gr8s.network::injection-rule-namespace rule)
                        (gr8s.network::injection-rule-secret-name rule)))))
          (multiple-value-bind (chain key)
              (and secret (gr8s.controllers::egress-client-certificate
                           (gr8s.network::secret-credential secret "tls.crt")
                           (gr8s.network::secret-credential secret "tls.key")))
            (if chain (values chain key) :unavailable)))))))

(defun node-runtime-ssh (node-runtime peer host port)
  "What the SSH bastion needs to log the Pod at PEER in to HOST's SSH on PORT with a
SecurityProfile's key (podster-wv1w.31): the preamble object, without the address the
proxy adds; :unavailable when the key, the host's known keys or the egress CA is
missing, which refuses the connection; NIL when no SSHKey rule selecting it names HOST
and PORT (22 unless the rule lists its ports, podster-wv1w.36)."
  (destructuring-bind (&optional ip-map specs cluster-policies profiles &rest more)
      (node-runtime-egress-view node-runtime)
    (declare (ignore specs cluster-policies more))
    (let* ((pod (and ip-map (gethash peer ip-map)))
           (rule (and pod (gr8s.network::ssh-key-rule (gr8s.network::pod-injection-rules pod profiles) host port))))
      (when rule
        (let* ((store (node-runtime-store node-runtime))
               (secret (ignore-errors
                        (gr8s.resources::get-core-resource
                         store "secrets" (gr8s.network::injection-rule-namespace rule)
                         (gr8s.network::injection-rule-secret-name rule))))
               (key (and secret (gr8s.network::secret-credential secret "ssh-privatekey")))
               (known (and secret (gr8s.network::secret-credential secret "known_hosts")))
               (ca (gr8s.controllers::egress-ca-key-pem store)))
          (if (and key known ca)
              (let ((preamble (gr8s.resources::core-object "host" host "privateKey" key "knownHosts" known "hostCA" ca)))
                (when (gr8s.network::injection-rule-user rule)
                  (setf (gethash "user" preamble) (gr8s.network::injection-rule-user rule)))
                preamble)
              :unavailable))))))

(defun node-runtime-signing (node-runtime pid &key (pod-pids #'node-runtime-pod-pids))
  "What the signing agent needs to sign for the process PID (podster-0ii.4): (values the
preamble for gr8s-ssh agent, the address of the Pod holding PID, the rule's name), or NIL
when PID is in no Pod a SigningKey rule selects, or its key can't be read. POD-PIDS lists
a Pod's processes."
  (destructuring-bind (&optional ip-map specs cluster-policies profiles &rest more)
      (node-runtime-egress-view node-runtime)
    (declare (ignore specs cluster-policies more))
    (let ((pods (and ip-map (remove-duplicates (loop for pod being the hash-values of ip-map collect pod)))))
      (dolist (pod pods)
        (let ((rule (gr8s.network::signing-key-rule (gr8s.network::pod-injection-rules pod profiles))))
          (when (and rule (member pid (funcall pod-pids node-runtime (gr8s.network::np-pod-namespace pod)
                                               (gr8s.network::np-pod-name pod))))
            (let* ((secret (ignore-errors
                            (gr8s.resources::get-core-resource
                             (node-runtime-store node-runtime) "secrets" (gr8s.network::injection-rule-namespace rule)
                             (gr8s.network::injection-rule-secret-name rule))))
                   (key (and secret (gr8s.network::secret-credential secret "ssh-privatekey"))))
              (return-from node-runtime-signing
                (if key
                    (values (gr8s.resources::core-object
                             "privateKey" key
                             "namespaces" (coerce (gr8s.network::injection-rule-signature-namespaces rule) 'vector))
                            (gr8s.network::np-pod-ip pod)
                            (node-runtime-rule-name rule))
                    (progn
                      (format *error-output* "gr8s signing agent: ~A/~A's signing key is unavailable~%"
                              (gr8s.network::np-pod-namespace pod) (gr8s.network::np-pod-name pod))
                      nil))))))))))

(defun node-runtime-egress-injector (node-runtime peer host scheme)
  "For the Pod at PEER, a request matcher injecting credentials into its requests to HOST
over SCHEME, or NIL when no SecurityProfile selecting it names HOST (podster-wv1w.3). The
matcher returns (values rule-name headers value refresh swaps), VALUE NIL when the Secret
or its key is missing, which the proxy refuses rather than send the request without its
credential. For an OAuthRefresh rule (podster-kn03), HEADERS is NIL, VALUE the real
refresh token and REFRESH a plist (:rotate function): the proxy calls it with the
alist of Secret keys -> new real tokens the refresh returned. RULE-NAME is the first
matching rule whose Secret records no stand-in; SWAPS are (stand-in credential rule-name)
for each matching rule whose Secret does, swapped in only where the request carries the
stand-in (podster-wv1w.27)."
  (destructuring-bind (&optional ip-map specs cluster-policies profiles sandbox-profiles namespace-labels)
      (node-runtime-egress-view node-runtime)
    (declare (ignore specs cluster-policies sandbox-profiles namespace-labels))
    (let* ((pod (and ip-map (gethash peer ip-map)))
           (rules (and pod (gr8s.network::pod-injection-rules pod profiles)))
           (store (node-runtime-store node-runtime)))
      (when (and rules (gr8s.network::injection-host-p rules host))
        (lambda (method path)
          (let ((rule nil) (secret nil) (swaps nil))
            ;; A client certificate goes on the handshake (podster-wv1w.32), and an SSH
            ;; key to the bastion (podster-wv1w.31), not in a header.
            (dolist (candidate (remove-if (lambda (kind) (member kind '(:client-certificate :ssh-key)))
                                          (gr8s.network::matching-injection-rules rules host scheme method path)
                                          :key #'gr8s.network::injection-rule-kind))
              ;; Qualified: gr8s.agent has no GET-CORE-RESOURCE of its own, and unqualified
              ;; the call signalled UNDEFINED-FUNCTION, which IGNORE-ERRORS made "no
              ;; credential", so no node ever injected one (podster-sxfe).
              (let* ((candidate-secret (ignore-errors
                                        (gr8s.resources::get-core-resource
                                         store "secrets" (gr8s.network::injection-rule-namespace candidate)
                                         (gr8s.network::injection-rule-secret-name candidate))))
                     (stand-in (and candidate-secret
                                    (eq :api-key (gr8s.network::injection-rule-kind candidate))
                                    (gr8s.network::secret-stand-in candidate-secret))))
                (cond (stand-in
                       ;; An expired stand-in is swapped for nothing, so a request carrying
                       ;; it is refused (podster-wv1w.30).
                       (push (list stand-in
                                   (and (not (gr8s.network::secret-stand-in-expired-p candidate-secret))
                                        (node-runtime-credential node-runtime candidate-secret
                                                                 (gr8s.network::injection-rule-secret-key candidate)))
                                   (node-runtime-rule-name candidate))
                             swaps))
                      ((null rule) (setf rule candidate secret candidate-secret)))))
            (setf swaps (nreverse swaps))
            (cond ((null rule) (and swaps (values nil nil nil nil swaps)))
                  ((eq :oauth-refresh (gr8s.network::injection-rule-kind rule))
                   (values (node-runtime-rule-name rule) nil
                           (and secret (node-runtime-credential
                                        node-runtime secret (gr8s.network::injection-rule-refresh-token-key rule)))
                           (list :rotate
                                 (lambda (tokens)
                                   (note-refreshed-credentials
                                    node-runtime (gr8s.network::np-pod-namespace pod) (gr8s.network::np-pod-name pod)
                                    secret tokens))
                                 :access-token-key (gr8s.network::injection-rule-access-token-key rule)
                                 :refresh-token-key (gr8s.network::injection-rule-refresh-token-key rule))
                           swaps))
                  (t
                   (let ((credential (and secret (node-runtime-credential
                                                  node-runtime secret (gr8s.network::injection-rule-secret-key rule)))))
                     (values (node-runtime-rule-name rule)
                             (gr8s.network::injection-rule-headers rule)
                             (and credential (gr8s.network::render-injection-value
                                              (gr8s.network::injection-rule-template rule) credential))
                             nil
                             swaps))))))))))

(defun node-runtime-rule-name (rule)
  "How flow events name RULE: its SecurityProfile, then its own name."
  (format nil "~A/~A" (gr8s.network::injection-rule-profile rule) (gr8s.network::injection-rule-name rule)))

(defun node-runtime-local-risk-ready-p (node-runtime)
  "True only while the latest received snapshot has a read-back-complete local
v2 backend risk map. Remote node acknowledgement is a separate requirement."
  (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
    (let ((ready (node-runtime-service-risk-ready-revision node-runtime)))
      (and (node-runtime-service-lb node-runtime)
           (service-lb-map (node-runtime-service-lb node-runtime) "gr8s_nat_risk_v2")
           (integerp ready) (>= ready 0)
           (= ready (node-runtime-received-revision node-runtime))))))

(defun ensure-node-snapshot-service-risk-ready
    (node-runtime &key (owner-lookup #'whistler/loader:map-lookup)
                       (owner-next-key #'whistler/loader:map-get-next-key))
  "Withhold a v2 snapshot ACK until risk and trusted owner rows are read back.
The snapshot worker retries NODE-SNAPSHOT-INCOMPLETE without losing Pod work."
  (let* ((dataplane (node-runtime-service-lb node-runtime))
         (risk (and dataplane (service-lb-map dataplane "gr8s_nat_risk_v2"))))
    (when risk
      (unless (node-runtime-local-risk-ready-p node-runtime)
        (error 'node-snapshot-incomplete
               :message "v2 Service risk inventory is not published for the current snapshot"))
      (let ((owners (service-lb-map dataplane "gr8s_nat_id_v2"))
            (network (node-runtime-network node-runtime)))
        (unless (and network
                     (gr8s.network::service-nat-identities-published-p
                      owners (gethash "serviceTranslations" network #())
                      :lookup owner-lookup :next-key owner-next-key))
          (error 'node-snapshot-incomplete
                 :message "v2 Service owner inventory is not published for the current snapshot"))))))

(defun snapshot-service-receiver-pairs (snapshot)
  (mapcar (lambda (proof)
            (cons (slot-value proof 'gr8s.node.v1::pod-uid)
                  (slot-value proof 'gr8s.node.v1::incarnation)))
          (slot-value snapshot 'gr8s.node.v1::service-receivers)))

(defun publish-node-snapshot-service-receivers (node-runtime snapshot)
  "Converge remote receiver bits before this snapshot may enable selectors.
Local receiver bits belong to CNI attachment and are never set here."
  (let* ((dataplane (node-runtime-service-lb node-runtime))
         (owners (and dataplane (service-lb-map dataplane "gr8s_nat_id_v2")))
         (network (node-runtime-network node-runtime)))
    (when (and (slot-value snapshot 'gr8s.node.v1::service-receivers)
               (null owners))
      (error 'node-snapshot-incomplete
             :message "v2 Service receiver map is unavailable"))
    (when owners
      (unless network
        (error 'node-snapshot-incomplete :message "v2 Service owner assignment is unavailable"))
      (handler-case
          (bt:with-lock-held (gr8s.network::*service-nat-owner-lifecycle-lock*)
            (gr8s.network::publish-service-nat-receiver-readiness
             owners (gethash "serviceTranslations" network #())
             (snapshot-service-receiver-pairs snapshot)
             (node-runtime-node-id node-runtime)))
        (error (condition)
          (error 'node-snapshot-incomplete
                 :message (format nil "v2 Service receiver publication failed: ~A" condition)))))))

(defun ensure-node-snapshot-service-receivers-ready
    (node-runtime snapshot &key (lookup #'whistler/loader:map-lookup))
  "Withhold ACK and selection until the snapshot's remote receiver bits are
read back, including exact local CNI readiness for any listed local owner."
  (let* ((dataplane (node-runtime-service-lb node-runtime))
         (owners (and dataplane (service-lb-map dataplane "gr8s_nat_id_v2")))
         (network (node-runtime-network node-runtime)))
    (when (and (slot-value snapshot 'gr8s.node.v1::service-receivers)
               (null owners))
      (error 'node-snapshot-incomplete
             :message "v2 Service receiver map is unavailable"))
    (when owners
      (unless (and network
                   (handler-case
                       (gr8s.network::service-nat-receiver-readiness-published-p
                        owners (gethash "serviceTranslations" network #())
                        (snapshot-service-receiver-pairs snapshot)
                        (node-runtime-node-id node-runtime) :lookup lookup)
                     (error () nil)))
        (error 'node-snapshot-incomplete
               :message "v2 Service receiver inventory is not published for the current snapshot")))))

(defun node-snapshot-service-risk-granted-p (snapshot)
  "Validate a nonempty grant against this snapshot's exact discovery bytes."
  (let ((grant (slot-value snapshot 'gr8s.node.v1::service-risk-grant-digest)))
    (unless (zerop (length grant))
      (unless (and (= 32 (length grant))
                   (equalp grant
                           (gr8s.protocol::service-risk-projection-digest
                            (slot-value snapshot
                                        'gr8s.node.v1::service-discovery-objects-json))))
        (error 'node-snapshot-incomplete
               :message "v2 Service grant does not match the current discovery projection"))
      t)))

(defun node-snapshot-service-grant-mode (node-runtime snapshot)
  "Classify a current grant or a server-retained previous grant.
A retained digest is useful only in the agent process that applied it before;
after restart an unknown old digest cannot authorize pinned selectors."
  (let* ((grant (slot-value snapshot 'gr8s.node.v1::service-risk-grant-digest))
         (network (slot-value snapshot 'gr8s.node.v1::network))
         (owners (and network
                      (slot-value network 'gr8s.node.v1::service-translations)))
         (receivers (slot-value snapshot 'gr8s.node.v1::service-receivers)))
    (cond ((zerop (length grant)) nil)
          ((/= 32 (length grant))
           (error 'node-snapshot-incomplete
                  :message "v2 Service grant has an invalid digest length"))
          ((and (equalp grant
                        (gr8s.protocol::service-risk-projection-digest
                         (slot-value snapshot
                                     'gr8s.node.v1::service-discovery-objects-json)))
                network (= (length owners) (length receivers)))
           :current)
          ((and network
                (equalp grant (node-runtime-service-selection-grant-digest node-runtime)))
           :retained)
          (t nil))))

(defun node-runtime-local-selection-ready-p (node-runtime)
  (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
    (let ((ready (node-runtime-service-selection-ready-revision node-runtime)))
      (and (integerp ready) (>= ready 0)
           (= ready (node-runtime-received-revision node-runtime))))))

(defun ensure-node-snapshot-service-selection-ready (node-runtime snapshot)
  "Do not ACK a granted snapshot until its Service tables were converged."
  (when (eq :current (node-snapshot-service-grant-mode node-runtime snapshot))
    (unless (and (node-runtime-local-risk-ready-p node-runtime)
                 (node-runtime-local-selection-ready-p node-runtime))
      (error 'node-snapshot-incomplete
             :message "v2 Service selection is not published for the current grant"))))

(defun converge-node-runtime-service-lb (node-runtime &key (publish-services-p nil supplied-p))
  "Keep v2 in the risk-only phase until this revision's grant was applied.
The v1 socket LB remains active; a validated grant can release v2 tables."
  (let ((controller (node-runtime-service-lb-controller node-runtime))
        (dataplane (node-runtime-service-lb node-runtime)))
    (when controller
      (converge-service-lb-controller
       controller :publish-services-p
       (if supplied-p publish-services-p
           (or (not (and dataplane (service-lb-map dataplane "gr8s_nat_risk_v2")))
               (node-runtime-local-selection-ready-p node-runtime)))))))

(defun node-runtime-external-cni-endpoints-path (node-runtime)
  "Return the durable external-CNI endpoint registry path for NODE-RUNTIME."
  (merge-pathnames "external-cni-endpoints.json"
                   (node-runtime-state-directory node-runtime)))

(defun node-runtime-external-cni-endpoint-list (node-runtime)
  "Return external endpoints as sorted (container-id interface-name address) rows."
  (bt:with-lock-held ((node-runtime-external-cni-endpoints-lock node-runtime))
    (sort
     (loop for key being the hash-keys of (node-runtime-external-cni-endpoints node-runtime)
             using (hash-value address)
           collect (list (car key) (cdr key) address))
     #'string< :key (lambda (row) (format nil "~A/~A" (first row) (second row))))))

(defun persist-node-runtime-external-cni-endpoints (node-runtime)
  "Atomically persist NODE-RUNTIME's external endpoint registry. Caller holds its lock."
  (write-private-text-atomically
   (node-runtime-external-cni-endpoints-path node-runtime)
   (com.inuoe.jzon:stringify
    (json-object
     "version" 1
     "endpoints"
     (coerce
      (sort
       (loop for key being the hash-keys of (node-runtime-external-cni-endpoints node-runtime)
               using (hash-value address)
             collect (json-object "containerID" (car key)
                                  "interfaceName" (cdr key)
                                  "address" address))
       #'string< :key (lambda (entry)
                        (format nil "~A/~A" (gethash "containerID" entry)
                                (gethash "interfaceName" entry))))
      'vector)))))

(defun load-node-runtime-external-cni-endpoints (node-runtime)
  "Load NODE-RUNTIME's durable external endpoint registry, if present."
  (let ((path (node-runtime-external-cni-endpoints-path node-runtime)))
    (when (probe-file path)
      (let* ((object (com.inuoe.jzon:parse (uiop:read-file-string path)))
             (entries (and (hash-table-p object) (gethash "endpoints" object))))
        (unless (and (= 1 (gethash "version" object 0)) (vectorp entries))
          (error "invalid external CNI endpoint registry"))
        (loop for entry across entries
              for container = (and (hash-table-p entry) (gethash "containerID" entry))
              for interface = (and (hash-table-p entry) (gethash "interfaceName" entry))
              for address = (and (hash-table-p entry) (gethash "address" entry))
              do (unless (and (safe-cni-container-id-p container)
                              (stringp interface) (plusp (length interface))
                              (ignore-errors (gr8s.controllers::parse-ipv4-integer address)))
                   (error "invalid external CNI endpoint registry entry"))
                 (setf (gethash (cons container interface)
                                (node-runtime-external-cni-endpoints node-runtime))
                       address)))))
  node-runtime)

(defun update-node-runtime-external-cni-endpoint
    (node-runtime command container interface &optional address)
  "Persist a successful external chained ADD or DEL in NODE-RUNTIME's registry."
  (when (member command '("ADD" "DEL") :test #'string=)
    (let ((key (cons container interface)))
      (bt:with-lock-held ((node-runtime-external-cni-endpoints-lock node-runtime))
        (let ((old (gethash key (node-runtime-external-cni-endpoints node-runtime)))
              (present (nth-value 1 (gethash key (node-runtime-external-cni-endpoints node-runtime)))))
          (if (string= command "ADD")
              (setf (gethash key (node-runtime-external-cni-endpoints node-runtime)) address)
              (remhash key (node-runtime-external-cni-endpoints node-runtime)))
          (handler-case
              (persist-node-runtime-external-cni-endpoints node-runtime)
            (error (condition)
              (if present
                  (setf (gethash key (node-runtime-external-cni-endpoints node-runtime)) old)
                  (remhash key (node-runtime-external-cni-endpoints node-runtime)))
              (error condition)))))))
  nil)

(defun make-node-runtime (state-directory runtime manager
                          &key wireguard-private-key
                               (network-reconciler
                                 (when manager
                                   (lambda (network previous-networks)
                                     (reconcile-node-overlay-network
                                      network previous-networks
                                      wireguard-private-key))))
                               dns-forward-rules dns-serve-zones
                               (cpu-manager-policy "none") reserved-cpus
                               (topology-manager-policy "none") (topology-manager-scope "container")
                               topology-manager-policy-options (memory-manager-policy "Static") reserved-memory)
  "Build and return a NODE-RUNTIME for STATE-DIRECTORY, opening its local desired-state
store (watch journal disabled, since the control plane serves every watch) and wiring in
RUNTIME and MANAGER. Replays any persisted node network -- applied or pending -- and
rebuilds the urgent-cleanup fence from the Pods already on disk, so a restart resumes
mid-deletion work even with the control plane unavailable. Starts no thread;
START-NODE-RUNTIME does that."
  (let* ((directory (uiop:ensure-directory-pathname state-directory))
         (store (open-store (merge-pathnames "desired/" directory)))
         (dynamic-resource-manager
           (when (containerd-runtime-p runtime)
             (gr8s.kubelet::make-dra-manager store directory))))
    ;; The control plane serves every watch; a journal here would only repeat its own.
    (setf (pod-store-watch-journal-p store) nil)
    (when (containerd-runtime-p runtime)
      (setf (containerd-runtime-resource-store runtime) store))
    (let ((node-runtime
            (%make-node-runtime
             :state-directory directory :runtime runtime :manager manager
             :dynamic-resource-manager dynamic-resource-manager
             :dns-forward-rules dns-forward-rules
             :dns-serve-zones dns-serve-zones
             :network-reconciler network-reconciler
             :wireguard-path-state-path (merge-pathnames "wireguard-paths.json" directory)
             :wireguard-path-state
             (handler-case
                 (load-wireguard-path-state (merge-pathnames "wireguard-paths.json" directory))
               (error (condition)
                 (format *error-output* "gr8s: ignoring invalid WireGuard path state: ~A~%"
                         condition)
                 (make-wireguard-path-state)))
             :store store :reconciler (make-reconciler store runtime))))
      (when (and manager (containerd-runtime-p runtime))
        (setf (gr8s.runtime.containerd:containerd-runtime-kubelet-root runtime)
              (uiop:ensure-directory-pathname gr8s.kubelet::*csi-kubelet-root*))
        (let ((devices (gr8s.kubelet::make-device-plugin-manager directory)))
          (setf (node-runtime-device-plugin-manager node-runtime) devices
                (gr8s.runtime.containerd:containerd-runtime-device-plugin-allocation-function runtime)
                (lambda (pod container)
                  (gr8s.kubelet::node-pod-device-config (node-runtime-resource-manager node-runtime) pod container))
                (gr8s.runtime.containerd:containerd-runtime-device-plugin-release-function runtime)
                (lambda (pod) (gr8s.kubelet::release-plugin-devices devices pod)))
          (let ((resources (gr8s.kubelet::make-node-resource-manager
                            directory :policy cpu-manager-policy :topology-policy topology-manager-policy
                            :topology-scope topology-manager-scope
                            :topology-policy-options topology-manager-policy-options
                            :reserved-cpus reserved-cpus :devices devices :runtime runtime :store store
                            :memory-policy memory-manager-policy :reserved-memory reserved-memory
                            :cpu-state-path (merge-pathnames "cpu_manager_state" (gr8s.runtime.containerd:containerd-runtime-kubelet-root runtime)))))
            (setf (node-runtime-resource-manager node-runtime) resources
                  (gr8s.runtime.containerd:containerd-runtime-resource-prepare-function runtime)
                  (lambda (pod) (gr8s.kubelet::prepare-node-pod-resources resources pod))
                  (gr8s.runtime.containerd:containerd-runtime-resource-config-function runtime)
                  (lambda (pod container config)
                    (bt:with-lock-held ((gr8s.kubelet::node-resource-manager-lock resources))
                      (gr8s.kubelet::node-container-resources resources pod container config)))
                  (gr8s.runtime.containerd:containerd-runtime-resource-release-function runtime)
                  (lambda (pod) (gr8s.kubelet::release-node-pod-resources resources pod))
                  (gr8s.runtime.containerd:containerd-runtime-resource-resize-function runtime)
                  (lambda (pod) (gr8s.kubelet::node-resource-resize-verdict resources pod))))))
      (when dynamic-resource-manager
        (setf (gr8s.runtime.containerd:containerd-runtime-dynamic-resource-prepare-function runtime)
              (lambda (pod)
                (gr8s.kubelet::prepare-pod-dynamic-resources dynamic-resource-manager pod))
              (gr8s.runtime.containerd:containerd-runtime-dynamic-resource-cdi-device-function runtime)
              (lambda (pod container)
                (gr8s.kubelet::container-dra-cdi-device-ids
                 dynamic-resource-manager pod container))
              (gr8s.runtime.containerd:containerd-runtime-dynamic-resource-unprepare-function runtime)
              (lambda (pod)
                (gr8s.kubelet::unprepare-pod-dynamic-resources dynamic-resource-manager pod))))
      (when (and manager (string= "external" (managed-containerd-cni-mode manager)))
        (load-node-runtime-external-cni-endpoints node-runtime))
      (let ((applied (read-node-network-file (node-runtime-network-path node-runtime)))
            (pending (read-node-network-file (node-runtime-network-pending-path node-runtime))))
        (when (or (null manager)
                  (string= "native" (managed-containerd-cni-mode manager)))
          (when applied
            (validate-node-network-object applied)
            (setf (node-runtime-network node-runtime) applied))
          (when (or pending applied)
            (configure-node-runtime-network node-runtime (or pending applied)
                                            :persist (not (null pending))))))
      (dolist (pod (list-pods store))
        (setf (gethash (pod-uid pod) (node-runtime-assigned-versions node-runtime))
              (pod-resource-version pod))
        ;; Rebuild the finite cleanup admission fence before the background
        ;; reconciler starts, including when the control plane is unavailable.
        (when (pod-runtime-cleanup-pending-p store pod)
          (let ((reconciler (node-runtime-reconciler node-runtime)))
            (setf (gethash (pod-uid pod) (reconciler-urgent-deletions reconciler)) t)
            (note-urgent-deletions-changed reconciler))))
      node-runtime)))

(defun node-runtime-network-path (node-runtime)
  "Pathname of the file holding the node's last fully-applied network assignment."
  (merge-pathnames "network.json" (node-runtime-state-directory node-runtime)))

(defun node-runtime-network-pending-path (node-runtime)
  "Pathname of the file holding network intent written before the kernel changes, kept
until they all succeed so a partial apply can be retried."
  (merge-pathnames "network-pending.json" (node-runtime-state-directory node-runtime)))

(defun read-node-network-file (path)
  "Parse the node-network JSON at PATH, or return NIL when the file does not exist."
  (when (probe-file path) (com.inuoe.jzon:parse path)))

(defun wireguard-endpoint-messages-object (endpoints)
  (coerce
   (mapcar (lambda (endpoint)
             (json-object "name" (slot-value endpoint 'gr8s.node.v1::name)
                          "address" (slot-value endpoint 'gr8s.node.v1::address)
                          "port" (slot-value endpoint 'gr8s.node.v1::port)))
           endpoints)
   'vector))

(defun wireguard-next-hop-object (hop)
  (let ((object
          (json-object
           "nodeID" (slot-value hop 'gr8s.node.v1::node-id)
           "nodeName" (slot-value hop 'gr8s.node.v1::node-name)
           "underlayAddress" (slot-value hop 'gr8s.node.v1::underlay-address)
           "wireguardPublicKey"
           (ag-grpc:base64-encode
            (slot-value hop 'gr8s.node.v1::wireguard-public-key))
           "wireguardListenPort"
           (slot-value hop 'gr8s.node.v1::wireguard-listen-port))))
    (let ((endpoints (slot-value hop 'gr8s.node.v1::wireguard-endpoints)))
      (when endpoints
        (setf (gethash "wireguardEndpoints" object)
              (wireguard-endpoint-messages-object endpoints))))
    object))

(defun node-network-object (network &optional routes)
  "Build the persisted node-network object (version 1) from the node-protocol NETWORK
message and its ROUTES. This is the on-disk and in-memory shape the rest of this file
validates and reconciles against."
  (let* ((backend (slot-value network 'gr8s.node.v1::overlay-backend))
         (cluster-cidrs
           (or (slot-value network 'gr8s.node.v1::cluster-pod-cidrs)
               (list (slot-value network 'gr8s.node.v1::cluster-pod-cidr))))
         (node-cidrs
           (or (slot-value network 'gr8s.node.v1::node-pod-cidrs)
               (list (slot-value network 'gr8s.node.v1::node-pod-cidr)))))
    (json-object
     "version" 1
     "clusterPodCIDR" (first cluster-cidrs)
     "clusterPodCIDRs" (coerce cluster-cidrs 'vector)
     "nodePodCIDR" (first node-cidrs)
     "nodePodCIDRs" (coerce node-cidrs 'vector)
     "serviceTranslations"
     (coerce (mapcar
              (lambda (identity)
                (json-object "podUID" (slot-value identity 'gr8s.node.v1::pod-uid)
                             "nodeID" (slot-value identity 'gr8s.node.v1::node-id)
                             "nodeName" (slot-value identity 'gr8s.node.v1::node-name)
                             "podIP" (slot-value identity 'gr8s.node.v1::pod-ip)
                             "address" (slot-value identity 'gr8s.node.v1::translation-ip)
                             "sandboxID" (slot-value identity 'gr8s.node.v1::sandbox-id)
                             "interfaceName" (slot-value identity 'gr8s.node.v1::interface-name)
                             "incarnationGeneration"
                             (slot-value identity 'gr8s.node.v1::incarnation-generation)))
              (slot-value network 'gr8s.node.v1::service-translations)) 'vector)
     "dnsAddress" (slot-value network 'gr8s.node.v1::dns-address)
     "vni" (slot-value network 'gr8s.node.v1::vni)
     "mtu" (slot-value network 'gr8s.node.v1::mtu)
     "underlayAddress" (slot-value network 'gr8s.node.v1::underlay-address)
     "overlayBackend" (if (zerop (length backend)) "vxlan" backend)
     "wireguardListenPort"
     (slot-value network 'gr8s.node.v1::wireguard-listen-port)
     "routes"
     (coerce
      (mapcar
       (lambda (route)
         (let ((object
                 (json-object
                  "nodeID" (slot-value route 'gr8s.node.v1::node-id)
                  "podCIDR" (slot-value route 'gr8s.node.v1::pod-cidr)
                  "podCIDRs"
                  (coerce (or (slot-value route 'gr8s.node.v1::pod-cidrs)
                              (list (slot-value route 'gr8s.node.v1::pod-cidr)))
                          'vector)
                  "underlayAddress"
                  (slot-value route 'gr8s.node.v1::underlay-address)
                  "region" (let ((value (slot-value route 'gr8s.node.v1::region)))
                             (if (plusp (length value)) value "unknown-region"))
                  "zone" (let ((value (slot-value route 'gr8s.node.v1::zone)))
                           (if (plusp (length value)) value "unknown-zone"))
                  "capacityScore" (slot-value route 'gr8s.node.v1::capacity-score)
                  "linkCost" (let ((value (slot-value route 'gr8s.node.v1::link-cost)))
                               (if (plusp value) value 100))))
               (key (slot-value route 'gr8s.node.v1::wireguard-public-key))
               (port (slot-value route 'gr8s.node.v1::wireguard-listen-port))
               (name (slot-value route 'gr8s.node.v1::node-name))
               (next-hop (slot-value route 'gr8s.node.v1::next-hop)))
           (when (plusp (length name))
             (setf (gethash "nodeName" object) name))
           (when (plusp (length key))
             (setf (gethash "wireguardPublicKey" object)
                   (ag-grpc:base64-encode key)))
           (when (plusp port)
             (setf (gethash "wireguardListenPort" object) port))
           (let ((endpoints (slot-value route 'gr8s.node.v1::wireguard-endpoints)))
             (when endpoints
               (setf (gethash "wireguardEndpoints" object)
                     (wireguard-endpoint-messages-object endpoints))))
           (when next-hop
             (setf (gethash "nextHop" object)
                   (wireguard-next-hop-object next-hop)))
           object))
       routes)
      'vector))))

(defun persisted-node-network-cidrs (network plural singular)
  "Return NETWORK's ordered CIDRs, falling back to its legacy singular field."
  (let ((values (gethash plural network)))
    (if values
        (progn
          (unless (and (vectorp values) (plusp (length values))
                       (every (lambda (value)
                                (and (stringp value) (plusp (length value))))
                              values))
            (invalid-cni "node network ~A must be a non-empty string array" plural))
          (coerce values 'list))
        (list (required-cni-string network singular)))))

(defun validate-node-network-cidr-pairs (network)
  "Validate ordered cluster/node Pod CIDRs and return the node CIDRs."
  (let ((cluster-cidrs
          (persisted-node-network-cidrs network "clusterPodCIDRs" "clusterPodCIDR"))
        (node-cidrs
          (persisted-node-network-cidrs network "nodePodCIDRs" "nodePodCIDR")))
    (unless (= (length cluster-cidrs) (length node-cidrs))
      (invalid-cni "cluster and node Pod CIDR families must have the same length"))
    (let ((families nil))
      (loop for cluster-cidr in cluster-cidrs
            for node-cidr in node-cidrs
            do (multiple-value-bind (cluster-family cluster-address cluster-prefix cluster-bits)
                   (parse-pod-cidr cluster-cidr)
                 (multiple-value-bind (node-family node-address node-prefix node-bits)
                     (parse-pod-cidr node-cidr)
                   (unless (and (eq cluster-family node-family)
                                (= cluster-bits node-bits)
                                (not (member node-family families))
                                (<= cluster-prefix node-prefix)
                                (<= node-prefix (- node-bits 2))
                                (= (ash cluster-address (- cluster-prefix cluster-bits))
                                   (ash node-address (- cluster-prefix node-bits)))
                                (zerop (logand node-address
                                               (1- (ash 1 (- node-bits node-prefix))))))
                     (invalid-cni "node Pod CIDR ~A is not a canonical subnet of ~A"
                                  node-cidr cluster-cidr))
                   (push node-family families)))))
    node-cidrs))

(defun validate-network-cidr (cidr)
  "Return (values ADDRESS PREFIX) for CIDR, a canonical IPv4 CIDR with a 0--30 prefix and
no host bits set. Signals INVALID-CNI on anything else."
  (handler-case
      (multiple-value-bind (address prefix) (parse-ipv4-cidr cidr)
        (unless (and (<= 0 prefix 30)
                     (zerop (logand address (1- (ash 1 (- 32 prefix))))))
          (invalid-cni "invalid network CIDR ~A" cidr))
        (values address prefix))
    (cni-error (condition) (error condition))
    (error () (invalid-cni "invalid network CIDR ~S" cidr))))

(defun network-cidr-subnet-p (subnet parent)
  "True when SUBNET lies wholly within PARENT (both validated as CIDRs). Signals
INVALID-CNI on a malformed CIDR."
  (multiple-value-bind (address prefix) (validate-network-cidr subnet)
    (multiple-value-bind (parent-address parent-prefix) (validate-network-cidr parent)
      (and (<= parent-prefix prefix)
           (= (ash address (- parent-prefix 32))
              (ash parent-address (- parent-prefix 32)))))))

(defun network-cidrs-overlap-p (left right)
  "True when LEFT and RIGHT overlap -- one contains the other at the shorter prefix.
Signals INVALID-CNI on a malformed CIDR."
  (multiple-value-bind (a a-prefix) (validate-network-cidr left)
    (multiple-value-bind (b b-prefix) (validate-network-cidr right)
      (let ((shift (- (min a-prefix b-prefix) 32)))
        (= (ash a shift) (ash b shift))))))

(defun pod-cidr-subnet-p (subnet parent)
  "Return whether canonical SUBNET lies wholly within same-family PARENT."
  (multiple-value-bind (family address prefix bits) (parse-pod-cidr subnet)
    (multiple-value-bind (parent-family parent-address parent-prefix parent-bits)
        (parse-pod-cidr parent)
      (and (eq family parent-family)
           (= bits parent-bits)
           (<= parent-prefix prefix)
           (zerop (logand address (1- (ash 1 (- bits prefix)))))
           (= (ash address (- parent-prefix bits))
              (ash parent-address (- parent-prefix bits)))
           (string= subnet
                    (format nil "~A/~D" (format-pod-address family address) prefix))))))

(defun validate-wireguard-peer-object (peer description)
  "Validate one authenticated direct peer or sparse next-hop JSON object."
  (unless (hash-table-p peer)
    (invalid-cni "invalid WireGuard ~A" description))
  (let ((id (required-cni-string peer "nodeID")))
    (unless (dns-label-p (gethash "nodeName" peer id))
      (invalid-cni "invalid WireGuard ~A node name" description)))
  (let ((name (gethash "nodeName" peer (gethash "nodeID" peer)))
        (address (required-cni-string peer "underlayAddress")))
    (unless (dns-label-p name)
      (invalid-cni "invalid WireGuard ~A node name" description))
    (handler-case (canonical-node-underlay-address address)
      (error () (invalid-cni "invalid WireGuard ~A underlay address" description))))
  (wireguard-decode-key
   (required-cni-string peer "wireguardPublicKey")
   (format nil "~A public key" description))
  (unless (typep (gethash "wireguardListenPort" peer) '(integer 1 65535))
    (invalid-cni "invalid WireGuard ~A listen port" description))
  (let ((names nil)
        (endpoints (gethash "wireguardEndpoints" peer #())))
    (unless (and (vectorp endpoints) (not (stringp endpoints)))
      (invalid-cni "WireGuard ~A endpoints must be an array" description))
    (loop for endpoint across endpoints
          do (unless (hash-table-p endpoint)
               (invalid-cni "invalid WireGuard ~A endpoint" description))
             (let ((name (required-cni-string endpoint "name"))
                   (address (required-cni-string endpoint "address"))
                   (port (gethash "port" endpoint)))
               (unless (and (dns-label-p name)
                            (not (member name names :test #'equal)))
                 (invalid-cni "invalid or duplicate WireGuard ~A endpoint name"
                              description))
               (handler-case (canonical-node-underlay-address address)
                 (error ()
                   (invalid-cni "invalid WireGuard ~A endpoint address" description)))
               (unless (typep port '(integer 1 65535))
                 (invalid-cni "invalid WireGuard ~A endpoint port" description))
               (push name names))))
  peer)

(defun validate-node-network-routes (network)
  "Validate NETWORK's peer routes across every configured Pod address family."
  (let ((routes (gethash "routes" network #()))
        (cluster-cidrs
          (persisted-node-network-cidrs network "clusterPodCIDRs" "clusterPodCIDR"))
        (cidrs (persisted-node-network-cidrs network "nodePodCIDRs" "nodePodCIDR"))
        (addresses (list (gethash "underlayAddress" network "")))
        (node-ids nil))
    (unless (and (vectorp routes) (not (stringp routes)))
      (invalid-cni "node routes must be an array"))
    (when (and (plusp (length routes)) (string= "" (first addresses)))
      (invalid-cni "peer routes require a local node underlay address"))
    (loop for route across routes
          do (unless (hash-table-p route) (invalid-cni "invalid node route"))
             (let* ((id (required-cni-string route "nodeID"))
                    (name (gethash "nodeName" route id))
                    (route-cidrs (gr8s.network::route-pod-cidrs route))
                    (address (required-cni-string route "underlayAddress")))
               (handler-case (canonical-node-underlay-address address)
                 (error () (invalid-cni "invalid peer underlay address ~A" address)))
               ;; A route leads with the peer's own CIDR for each family, in order; after
               ;; them come those of virtual nodes it hosts, such as browser nodes, whose
               ;; Pods are reached through it (podster-epec). Each lies in the cluster's
               ;; range and overlaps nothing else this node routes.
               (unless (and (>= (length route-cidrs) (length cluster-cidrs))
                            (loop for cidr in route-cidrs
                                  for cluster-cidr in cluster-cidrs
                                  always (pod-cidr-subnet-p cidr cluster-cidr))
                            (loop for (cidr . rest) on route-cidrs
                                  always (and (some (lambda (cluster-cidr) (pod-cidr-subnet-p cidr cluster-cidr))
                                                    cluster-cidrs)
                                              (notany (lambda (other) (pod-cidrs-overlap-p cidr other))
                                                      (append rest cidrs))))
                            (not (member id node-ids :test #'string=))
                            (not (member address addresses :test #'string=)))
                 (invalid-cni "conflicting or out-of-range peer routes ~{~A~^, ~}"
                              route-cidrs))
               (when (string= "wireguard" (gethash "overlayBackend" network "vxlan"))
                 (validate-wireguard-peer-object route "peer")
                 (let ((next-hop (gethash "nextHop" route)))
                   (when next-hop
                     (validate-wireguard-peer-object next-hop "next hop"))))
               (unless (dns-label-p name)
                 (invalid-cni "invalid peer node name ~A" name))
               (dolist (field '("region" "zone"))
                 (let ((value (gethash field route "unknown")))
                   (unless (and (stringp value) (plusp (length value))
                                (<= (length value) 253))
                     (invalid-cni "invalid peer ~A" field))))
               (unless (typep (gethash "capacityScore" route 0) '(integer 0 100000))
                 (invalid-cni "invalid peer capacity score"))
               (unless (typep (gethash "linkCost" route 100) '(integer 0 100))
                 (invalid-cni "invalid peer link cost"))
               (setf cidrs (nconc route-cidrs cidrs))
               (push address addresses)
               (push id node-ids))))
  network)

(defun validate-node-network-object (network)
  "Validate a persisted or assigned node network end to end: version 1, node Pod CIDR a
subnet of the cluster Pod CIDR, a valid (or empty) local underlay address, valid peer
routes, the DNS address equal to the link-local Pod gateway, and MTU and VNI in range.
Returns NETWORK; signals INVALID-CNI on any violation."
  (unless (and (hash-table-p network) (eql 1 (gethash "version" network)))
    (invalid-cni "invalid persisted node network format"))
  (validate-node-network-cidr-pairs network)
  (gr8s.network::validate-service-translation-network network)
  (let ((address (gethash "underlayAddress" network "")))
    (unless (equal address "")
      (handler-case (canonical-node-underlay-address address)
        (error () (invalid-cni "invalid local node underlay address ~S" address)))))
  (validate-node-network-routes network)
  (let ((server (required-cni-string network "dnsAddress")))
    (unless (string= *node-gateway-address* server)
      (invalid-cni "the cluster's node gateway is ~A and this node's is ~A: start every node with the ~
same --node-gateway" server *node-gateway-address*)))
  (unless (typep (gethash "mtu" network) '(integer 576 9000))
    (invalid-cni "invalid node network MTU"))
  (unless (typep (gethash "vni" network) '(integer 1 16777215))
    (invalid-cni "invalid VXLAN network identifier"))
  (let ((backend (gethash "overlayBackend" network "vxlan")))
    (unless (member backend '("vxlan" "wireguard") :test #'string=)
      (invalid-cni "invalid overlay backend ~A" backend))
    (when (and (string= backend "wireguard")
               (not (typep (gethash "wireguardListenPort" network)
                           '(integer 1 65535))))
      (invalid-cni "invalid WireGuard listen port")))
  network)

(defun publish-node-runtime-service-nat-inventory
    (node-runtime &optional (network (node-runtime-network node-runtime))
     &key reset-readiness previous-networks (ipam (node-runtime-ipam node-runtime)))
  "Seed the shared v2 managed-address and identity tables from the network assignment.
Called after a new assignment and after a retained Service LB map is opened on
restart, since the network may be restored before the dataplane starts."
  (let* ((dataplane (node-runtime-service-lb node-runtime))
         (managed (and dataplane (service-lb-map dataplane "gr8s_nat_pod_v2")))
         (identities (and dataplane (service-lb-map dataplane "gr8s_nat_id_v2"))))
    (when (and managed network)
      (gr8s.network::publish-service-nat-managed-cidrs
       managed (persisted-node-network-cidrs network "clusterPodCIDRs" "clusterPodCIDR")))
    (when (and identities reset-readiness)
      (gr8s.network::clear-service-nat-owner-readiness identities))
    (when (and identities network)
      (bt:with-lock-held (gr8s.network::*service-nat-owner-lifecycle-lock*)
       (gr8s.network::publish-service-nat-identities
        identities (gethash "serviceTranslations" network #())
        :preserve-readiness (not reset-readiness))
       (when previous-networks
        ;; CNI leases are allocated before owner rows are written. Hold IPAM
        ;; through retirement so a concurrent ADD cannot be mistaken for a
        ;; withdrawn replicated claim in this agent process.
        (if ipam
            (bt:with-lock-held ((node-ipam-lock ipam))
              (gr8s.network::retire-service-nat-withdrawn-identities
               identities previous-networks (gethash "serviceTranslations" network #())
               (loop for key being the hash-keys of (node-ipam-service-snat-allocations ipam)
                       using (hash-value alias)
                     for addresses = (gethash key (node-ipam-allocations ipam))
                     for primary = (find-if-not (lambda (address) (find #\: address)) addresses)
                     when (and primary alias)
                       append (gr8s.network::service-nat-identity-pair
                               (node-runtime-node-id node-runtime) (car key) (cdr key)
                               primary alias))))
            (gr8s.network::retire-service-nat-withdrawn-identities
             identities previous-networks (gethash "serviceTranslations" network #()) nil)))))))

(defun configure-node-runtime-network (node-runtime network &key (persist t))
  "Apply NETWORK as this node's overlay configuration and record it on the runtime.
Validates NETWORK, opens IPAM if needed and -- under the network lock -- refuses to change
the durable node Pod CIDR, then (when PERSIST) writes pending intent, runs the network
reconciler to converge the kernel, admits the overlay through an active host firewalld
(fail-soft, managed nodes only), and promotes pending to applied. Leaves CNI operations
ready for new Pods. Returns the NODE-RUNTIME; signals INVALID-CNI on an invalid or
conflicting network."
  (validate-node-network-object network)
  (let ((runtime (node-runtime-runtime node-runtime))
        (address (gethash "underlayAddress" network "")))
    (when (and (typep runtime 'containerd-runtime) (plusp (length address)))
      (setf (containerd-runtime-host-address runtime) address)))
  (when (node-runtime-manager node-runtime)
    (validate-pod-pool-host-routes (persisted-node-network-cidrs
                                    network "clusterPodCIDRs" "clusterPodCIDR")
                                  (node-runtime-state-directory node-runtime)))
  (bt:with-lock-held ((node-runtime-network-lock node-runtime))
    (let ((existing (node-runtime-network node-runtime)))
      (when (and existing
                 (not (equal (persisted-node-network-cidrs
                              existing "nodePodCIDRs" "nodePodCIDR")
                             (persisted-node-network-cidrs
                              network "nodePodCIDRs" "nodePodCIDR"))))
        (invalid-cni "refusing to change the agent's durable Pod CIDR")))
    (let ((ipam
            (or (node-runtime-ipam node-runtime)
                (open-node-ipam
                 (merge-pathnames "ipam/" (node-runtime-state-directory node-runtime))
                 (persisted-node-network-cidrs
                  network "nodePodCIDRs" "nodePodCIDR")))))
      (let ((previous (remove nil (list
                                    (node-runtime-network node-runtime)
                                    (read-node-network-file (node-runtime-network-path node-runtime))
                                    (read-node-network-file (node-runtime-network-pending-path node-runtime))))))
        (dolist (old previous) (validate-node-network-object old))
        ;; Write intent first. Retain the last applied network until all kernel
        ;; changes succeed so partial peer installation/removal can be retried.
        (when persist
          (write-private-text-atomically
           (node-runtime-network-pending-path node-runtime)
           (com.inuoe.jzon:stringify network)))
        (when (node-runtime-network-reconciler node-runtime)
          (funcall (node-runtime-network-reconciler node-runtime) network previous))
        ;; Admit this node's overlay through an active host firewalld (podster-vwy):
        ;; cross-node traffic is kernel-routed (conntrack-tracked), so firewalld
        ;; would drop the forwarded/encapsulated packets without a scoped ACCEPT.
        ;; No-op without firewalld; fail-soft. Only meaningful for a managed node.
        (ignore-errors (ensure-node-runtime-overlay-firewall node-runtime network))
        ;; SNAT Pod->remote-node InternalIP so node-local scrapes (node-exporter,
        ;; kubelet) reach peers over the underlay (podster-v7c). nft, not firewalld:
        ;; required even on a node without firewalld. Fail-soft.
        (ignore-errors (ensure-node-runtime-overlay-snat node-runtime network))
        ;; Masquerade Pod traffic leaving the cluster, so its replies come back
        ;; (podster-swq). Fail-soft, as the overlay SNAT.
        (ignore-errors (ensure-node-runtime-pod-egress-snat node-runtime network))
        ;; Retire withdrawn owner incarnations while the previous applied
        ;; network is still durable. A crash after promotion must not strand
        ;; enabled rows that the new assignment no longer names.
        (publish-node-runtime-service-nat-inventory
         node-runtime network :previous-networks previous :ipam ipam)
        (when persist
          (write-private-text-atomically
           (node-runtime-network-path node-runtime)
           (com.inuoe.jzon:stringify network))
          (when (probe-file (node-runtime-network-pending-path node-runtime))
            (delete-file (node-runtime-network-pending-path node-runtime)))))
      (setf (node-runtime-network node-runtime) network
            (node-runtime-ipam node-runtime) ipam
            (node-runtime-cni-operations node-runtime)
            (make-routed-cni-operations
             ipam :node-id (node-runtime-node-id node-runtime)
                  :service-risk-ready-p
                  (lambda () (node-runtime-local-risk-ready-p node-runtime))
                  :mtu (gethash "mtu" network)
                  :dns-address (gethash "dnsAddress" network)
                  ;; Where the socket LB pins its maps: egress capture names Pods
                  ;; by the namespace cookies recorded there (podster-uevw).
                  :egress-pin-directory
                  (let ((manager (node-runtime-manager node-runtime)))
                    (and manager
                         (namestring (merge-pathnames
                                      "service-lb/"
                                      (uiop:ensure-directory-pathname
                                       (managed-containerd-bpf-directory manager))))))))))
  node-runtime)

(defun node-network-overlay-firewall-identity (network)
  "Return NETWORK's firewalld identity as (Pod-CIDR interface UDP-port), and for VXLAN,
which authenticates nothing, the peer nodes' underlay addresses as a fourth element:
its port is opened to those alone, and again whenever they change (podster-g4nm.35)."
  (let* ((cidrs (persisted-node-network-cidrs network "nodePodCIDRs" "nodePodCIDR"))
         (cidr-value (if (rest cidrs) cidrs (first cidrs))))
    (if (string= "wireguard" (gethash "overlayBackend" network "vxlan"))
      (list cidr-value
            +node-wireguard-interface+
            (gethash "wireguardListenPort" network))
      (list cidr-value
            +node-vxlan-interface+
            +node-vxlan-udp-port+
            (sort (remove-duplicates (remove-if-not #'stringp (mapcar #'cdr (gr8s.network::node-vxlan-route-pairs network)))
                                     :test #'string=)
                  #'string<)))))

(defun call-overlay-firewall-function (function identity)
  "Call FUNCTION with the Pod CIDR, interface and UDP port in IDENTITY, and its peers
when it has them."
  (destructuring-bind (cidr interface port &rest peers) identity
    (if peers
        (funcall function cidr :interface interface :port port :peers (first peers))
        (funcall function cidr :interface interface :port port))))

(defun ensure-node-runtime-overlay-firewall
    (node-runtime network &key (ensure #'ensure-overlay-firewall)
                               (remove #'remove-overlay-firewall))
  "Admit NETWORK's overlay once per NODE-RUNTIME process, using ENSURE to apply it.
Repeated cached snapshots carry the same desired network; remembering a successful
apply prevents each snapshot from spawning three firewall-cmd processes. A failed or
inactive-firewalld attempt is not remembered, so a later snapshot can retry."
  (when (and (node-runtime-manager node-runtime)
             (plusp (length (gethash "underlayAddress" network ""))))
    (let ((desired (node-network-overlay-firewall-identity network))
          (current (node-runtime-overlay-firewall-identity node-runtime)))
      (unless (equal desired current)
        (when current
          (ignore-errors (call-overlay-firewall-function remove current))
          (setf (node-runtime-overlay-firewall-identity node-runtime) nil))
        (when (call-overlay-firewall-function ensure desired)
          (setf (node-runtime-overlay-firewall-identity node-runtime) desired)
          t)))))

(defun ensure-node-runtime-overlay-snat (node-runtime network)
  "Install NETWORK's Pod->remote-node-InternalIP masquerade via nft, once per identity.
Unlike the overlay ACCEPTs this is NOT firewalld-gated: the SNAT is required wherever
Pods egress to a peer node's host IP over the WireGuard underlay, including on a node
with no firewalld (podster-v7c). Re-applies when the Pod CIDRs or peer set change."
  (when (and (node-runtime-manager node-runtime)
             (plusp (length (gethash "underlayAddress" network ""))))
    (let* ((cidrs (persisted-node-network-cidrs network "nodePodCIDRs" "nodePodCIDR"))
           (underlays (sort (remove-duplicates
                             (remove nil (mapcar #'cdr (gr8s.network::node-vxlan-route-pairs network)))
                             :test #'equal)
                            #'string<))
           (desired (and cidrs underlays (list cidrs underlays)))
           (current (node-runtime-overlay-snat-identity node-runtime)))
      (unless (equal desired current)
        (cond
          (desired
           (when (gr8s.network::ensure-overlay-snat cidrs underlays)
             (setf (node-runtime-overlay-snat-identity node-runtime) desired)
             t))
          (t
           (ignore-errors (gr8s.network::remove-overlay-snat))
           (setf (node-runtime-overlay-snat-identity node-runtime) nil)))))))

(defun ensure-node-runtime-pod-egress-snat (node-runtime network)
  "Masquerade NETWORK's Pod traffic leaving the cluster's Pod CIDRs (podster-swq), once
per identity; withdraw it when *MASQUERADE-POD-EGRESS* is off or the CIDRs are gone."
  (when (node-runtime-manager node-runtime)
    (let* ((pods (ignore-errors (persisted-node-network-cidrs network "nodePodCIDRs" "nodePodCIDR")))
           (clusters (ignore-errors (persisted-node-network-cidrs network "clusterPodCIDRs" "clusterPodCIDR")))
           ;; :OFF, not NIL, so an agent that starts with it off still withdraws a
           ;; table an earlier run left.
           (desired (or (and gr8s.network::*masquerade-pod-egress* pods clusters (list pods clusters)) :off))
           (current (node-runtime-pod-egress-snat-identity node-runtime)))
      (unless (equal desired current)
        (if (eq desired :off)
            (when (gr8s.network::remove-pod-egress-snat)
              (setf (node-runtime-pod-egress-snat-identity node-runtime) :off))
            (when (gr8s.network::ensure-pod-egress-snat pods clusters)
              (setf (node-runtime-pod-egress-snat-identity node-runtime) desired)
              t))))))

(defun apply-node-runtime-network (node-runtime snapshot)
  "Configure the node network from SNAPSHOT's assigned network. A managed agent given no
assigned network signals INVALID-CNI in native mode; external CNI mode leaves all
link, route, overlay and IPAM ownership to the configured plugins."
  (when (and (node-runtime-manager node-runtime)
             (string= "external"
                      (managed-containerd-cni-mode (node-runtime-manager node-runtime))))
    (return-from apply-node-runtime-network nil))
  (let ((network (slot-value snapshot 'gr8s.node.v1::network)))
    (cond
      (network (configure-node-runtime-network node-runtime (node-network-object network (slot-value snapshot 'gr8s.node.v1::routes))))
      ((node-runtime-manager node-runtime)
       (invalid-cni "managed agent snapshot has no assigned network")))))

(defun node-runtime-has-allocations-p (node-runtime)
  "Report whether durable Pod leases require preserving the node dataplane."
  (let ((ipam (node-runtime-ipam node-runtime)))
    (and ipam
         (bt:with-lock-held ((node-ipam-lock ipam))
           (plusp (hash-table-count (node-ipam-allocations ipam)))))))

(defun cleanup-node-runtime-gateway (node-runtime)
  "Remove the owned gateway after node services stop and all leases are gone."
  ;; Keep the gateway while Pods or partially installed leases outlive us.
  (when (and (node-runtime-manager node-runtime)
             (string= "native" (managed-containerd-cni-mode (node-runtime-manager node-runtime)))
             (node-runtime-ipam node-runtime)
             (not (node-runtime-has-allocations-p node-runtime)))
    (remove-node-gateway)
    ;; The node is going away with no Pods left; withdraw the overlay firewall
    ;; accepts we programmed (podster-vwy) so the host firewall is left as we
    ;; found it. Fail-soft; a no-op without an active firewalld.
    (let ((identity (node-runtime-overlay-firewall-identity node-runtime)))
      (when identity
        (ignore-errors
          (call-overlay-firewall-function #'remove-overlay-firewall identity))))
    ;; Withdraw the Pod->remote-node masquerade too (podster-v7c).
    (when (node-runtime-overlay-snat-identity node-runtime)
      (ignore-errors (gr8s.network::remove-overlay-snat))
      (setf (node-runtime-overlay-snat-identity node-runtime) nil))
    ;; And the Pod egress masquerade (podster-swq).
    (when (consp (node-runtime-pod-egress-snat-identity node-runtime))
      (ignore-errors (gr8s.network::remove-pod-egress-snat))
      (setf (node-runtime-pod-egress-snat-identity node-runtime) nil))))

(defun reconcile-cached-node-network (node-runtime)
  "Re-apply the node's durable network to repair kernel state -- e.g. VXLAN FDB entries a
link event flushed -- even when the control-plane revision has not changed, re-ensuring
the node gateway when Pods still hold allocations. Held under the apply lock; a no-op
without a network reconciler. Returns NIL."
  ;; Kernel link events can flush permanent VXLAN FDB entries even when the
  ;; control-plane revision is unchanged. Repair from durable local topology.
  (when (and (node-runtime-network-reconciler node-runtime)
             (or (null (node-runtime-manager node-runtime))
                 (string= "native"
                          (managed-containerd-cni-mode (node-runtime-manager node-runtime)))))
    (bt:with-lock-held ((node-runtime-apply-lock node-runtime))
      (let* ((pending (read-node-network-file (node-runtime-network-pending-path node-runtime)))
             (network (or pending (node-runtime-network node-runtime))))
        (when network
          (configure-node-runtime-network node-runtime network :persist (not (null pending)))
          (when (and (node-runtime-manager node-runtime)
                     (node-runtime-has-allocations-p node-runtime))
            (ensure-node-gateway))))))
  nil)

(defun update-node-runtime-wireguard-path-telemetry
    (node-runtime network
     &key (start #'try-start-wireguard-path-telemetry-dataplane)
       (poll #'poll-wireguard-path-telemetry))
  "Lazily sample passive telemetry before endpoint selection can change."
  (unless (node-runtime-wireguard-path-telemetry node-runtime)
    (setf (node-runtime-wireguard-path-telemetry node-runtime) (funcall start)))
  (let ((dataplane (node-runtime-wireguard-path-telemetry node-runtime)))
    (when dataplane
      (apply-wireguard-path-telemetry-samples
       (node-runtime-wireguard-path-state node-runtime)
       (funcall poll dataplane network))))
  nil)

(defun reconcile-node-runtime-wireguard-paths (node-runtime)
  "Observe, trial and durably select WireGuard endpoints; fail soft on a tick."
  (let ((network (node-runtime-network node-runtime)))
    (when (and network
               (string= "wireguard" (gethash "overlayBackend" network "vxlan")))
      (handler-case
          (progn
            (update-node-runtime-wireguard-path-telemetry node-runtime network)
            (reconcile-wireguard-path-state
             (node-runtime-wireguard-path-state node-runtime) network
             :probe-function (lambda (route) (probe-wireguard-route route)))
            (reconcile-wireguard-path-mtus
             (node-runtime-wireguard-path-state node-runtime) network)
            (apply-wireguard-selected-safe-mtu
             (node-runtime-wireguard-path-state node-runtime) network)
            (persist-wireguard-path-state
             (node-runtime-wireguard-path-state-path node-runtime)
             (node-runtime-wireguard-path-state node-runtime))
            ;; Path evidence is runtime state, not a control-plane snapshot; make
            ;; Service choices follow it on the same reconciliation tick.
            (when (node-runtime-service-lb-controller node-runtime)
              (converge-node-runtime-service-lb node-runtime)))
        (error (condition)
          (format *error-output* "gr8s: WireGuard path reconciliation failed: ~A~%"
                  condition)))))
  nil)

(defun service-endpoint-route (network address)
  (find-if (lambda (route)
             (ignore-errors
               (ipv4-cidr-contains-p (gethash "podCIDR" route) address)))
           (coerce (gethash "routes" network #()) 'list)))

(defun steer-service-endpoints (node-runtime endpoints &key (maximum 4))
  "Choose a bounded, deterministic backend subset from local authenticated state."
  (let ((network (node-runtime-network node-runtime))
        (state (node-runtime-wireguard-path-state node-runtime)))
    (if (or (null network) (<= (length endpoints) 1))
        endpoints
        (let* ((routes (coerce (gethash "routes" network #()) 'list))
               ;; A same-zone route carries the source's authenticated region/zone.
               ;; When this node is alone in its zone, keep a distinct local domain.
               (same-zone-route (find 1 routes :key (lambda (route)
                                                      (gethash "linkCost" route 100))))
               (local-domain
                 (if same-zone-route
                     (list (gethash "region" same-zone-route "unknown-region")
                           (gethash "zone" same-zone-route "unknown-zone"))
                     (list "local" "local")))
               (ranked
                (rank-network-steering-candidates
                 (loop for endpoint in endpoints
                       for address = (first endpoint)
                       for route = (service-endpoint-route network address)
                       for next-hop = (and route (gethash "nextHop" route))
                       for peer-id = (and route (gethash "nodeID" (or next-hop route)))
                       for peer = (and peer-id state
                                       (gethash peer-id
                                                (wireguard-path-state-peers state)))
                       for observation = (and peer
                                              (wireguard-peer-path-state-selected peer)
                                              (wireguard-observation-for-endpoint
                                               peer
                                               (wireguard-peer-path-state-selected peer)))
                       collect
                       (list
                        :value endpoint
                        :node-name (if route (gethash "nodeName" route) "local")
                        :same-node (null route)
                        :same-zone (and route (= 1 (gethash "linkCost" route 100)))
                        :same-region (and route (<= (gethash "linkCost" route 100) 10))
                        :failure-domain (if route
                                            (list (gethash "region" route "unknown-region")
                                                  (gethash "zone" route "unknown-zone"))
                                            local-domain)
                        :capacity (if route (gethash "capacityScore" route 0) 100000)
                        :link-cost (if route (gethash "linkCost" route 100) 0)
                        :healthy (if observation
                                     (wireguard-path-healthy-p observation)
                                     t)
                        :path-score (if observation
                                        (wireguard-path-score observation)
                                        (if route 10000 0))
                        :active-flows
                        (if observation
                            (wireguard-path-observation-passive-active-flows observation)
                            0))))))
          (mapcar (lambda (candidate) (getf candidate :value))
                  (subseq ranked 0 (min (length ranked) (max 1 (min maximum 16)))))))))

(defun handle-node-runtime-cni
    (node-runtime request &key (chained-operations (make-chained-cni-operations)))
  "Service one agent CNI REQUEST in the manager's configured ownership mode.
External mode treats gr8s as an optional chained policy plugin and never requires
the native node IPAM. Native mode dispatches to the assigned routed CNI operations."
  (if (and (node-runtime-manager node-runtime)
           (string= "external"
                    (managed-containerd-cni-mode (node-runtime-manager node-runtime))))
      (let ((response
              (handle-agent-cni-request request :operations chained-operations :chained t)))
        (if (slot-value response 'gr8s.node.v1::success)
            (handler-case
                (let* ((command (slot-value request 'gr8s.node.v1::command))
                       (configuration
                         (when (string= command "ADD")
                           (parse-cni-configuration
                            (trivial-utf-8:utf-8-bytes-to-string
                             (slot-value request 'gr8s.node.v1::network-configuration))
                            :require-previous t)))
                       (address (and configuration
                                     (chained-cni-ipv4-address
                                      (cni-configuration-previous-result configuration)))))
                  (update-node-runtime-external-cni-endpoint
                   node-runtime command
                   (slot-value request 'gr8s.node.v1::container-id)
                   (slot-value request 'gr8s.node.v1::interface-name)
                   address)
                  response)
              (error (condition) (agent-cni-error-response condition)))
            response))
      (let ((operations
              (bt:with-lock-held ((node-runtime-network-lock node-runtime))
                (node-runtime-cni-operations node-runtime))))
        (if operations
            (handle-agent-cni-request request :operations operations :chained nil)
            (agent-cni-error-response
             (make-condition 'cni-error :message "node network assignment is not ready"))))))

(defun node-runtime-stopping-p (node-runtime)
  "True when a stop has been requested of NODE-RUNTIME (read under its lock)."
  (bt:with-lock-held ((node-runtime-lock node-runtime))
    (node-runtime-stop-requested node-runtime)))

(defun wait-for-node-runtime-stop (node-runtime)
  "Block until a stop is requested of NODE-RUNTIME, waiting on its state condition under
the runtime lock."
  (bt:with-lock-held ((node-runtime-lock node-runtime))
    (loop until (node-runtime-stop-requested node-runtime)
          do (bt:condition-wait
              (node-runtime-state-changed node-runtime)
              (node-runtime-lock node-runtime)))))

(defparameter +network-repair-seconds+ 60
  "How often the reconciliation worker re-applies the node network and every Pod's dataplane
tables as a repair when nothing asked for it. A snapshot or a new Pod address converges them at
once, and a kernel event reporting a route, link or VXLAN forwarding entry gone makes the repair
due at once (START-NETWORK-EVENT-MONITOR); this backstop only mends drift no event reported. Run
every second it cost an idle node ~4% of a vCPU.")

(defun start-network-event-monitor (node-runtime)
  "Watch rtnetlink from a thread of its own and make the next network repair due whenever the
kernel reports something the node network may rely on going away. Returns the thread, or NIL
when the monitor can't be opened: the periodic repair still runs."
  (let ((fd (handler-case (gr8s.network::open-rtnetlink-monitor)
              (error (condition)
                (format *error-output* "gr8s: watching kernel network events failed, repairing every ~Ds: ~A~%"
                        +network-repair-seconds+ condition)
                nil))))
    (when fd
      (bt:make-thread
       (lambda ()
         (unwind-protect
              (let ((buffer (make-array 65536 :element-type '(unsigned-byte 8))))
                (loop until (node-runtime-stopping-p node-runtime)
                      do (when (and (sb-sys:wait-until-fd-usable fd :input 1)
                                    (ignore-errors (gr8s.network::drain-rtnetlink-monitor fd buffer)))
                           ;; The worker's next tick, within a second, repairs.
                           (setf (node-runtime-next-network-repair node-runtime) 0))))
           (sb-posix:close fd)))
       :name "gr8s network event monitor"))))

(defun network-repair-due-p (node-runtime)
  "True, and the next repair scheduled, once +NETWORK-REPAIR-SECONDS+ have passed since the last."
  (let ((now (get-internal-real-time)))
    (when (>= now (node-runtime-next-network-repair node-runtime))
      (setf (node-runtime-next-network-repair node-runtime)
            (+ now (* +network-repair-seconds+ internal-time-units-per-second)))
      t)))

(defparameter +orphaned-volume-cleanup-seconds+ 2
  "How often snapshot application looks for orphaned Pod volumes, as the kubelet's housekeeping period.")

(defparameter +container-log-rotation-seconds+ 10
  "How often the agent looks for container logs to rotate, as kubelet does.")

(defun rotate-node-container-logs (node-runtime)
  "Rotate the logs of this node's running containers that have grown too large, at most
every +CONTAINER-LOG-ROTATION-SECONDS+. Fail-soft: the next look tries again."
  (when (>= (get-internal-real-time) (node-runtime-next-log-rotation node-runtime))
    (setf (node-runtime-next-log-rotation node-runtime)
          (+ (get-internal-real-time) (* +container-log-rotation-seconds+ internal-time-units-per-second)))
    (handler-case (runtime-rotate-logs (node-runtime-runtime node-runtime))
      (error (condition)
        (format *error-output* "gr8s: container log rotation failed: ~A~%" condition)))))

(defun run-node-runtime-body (node-runtime)
  "Run the agent's main loop: start the reconciliation worker (which each tick repairs the
cached network and re-converges NetworkPolicy and host-port forwarders, fail-soft), mark
the runtime running and notify waiters, then block until a stop is requested. On exit,
unwinds every service it started -- the worker, the host- and node-port forwarders, the
health-check servers and runtime deletions."
  (unwind-protect
       (progn
         (when (node-runtime-device-plugin-manager node-runtime)
           (gr8s.kubelet::start-device-plugin-manager (node-runtime-device-plugin-manager node-runtime)))
         (when (node-runtime-resource-manager node-runtime)
           (gr8s.kubelet::verify-node-resource-recovery (node-runtime-resource-manager node-runtime))
           (gr8s.kubelet::save-node-resource-checkpoint (node-runtime-resource-manager node-runtime))
           (setf (node-runtime-pod-resources-server node-runtime)
                 (gr8s.kubelet::start-podresources-server (node-runtime-resource-manager node-runtime)
                                                        (node-runtime-dynamic-resource-manager node-runtime))))
         (setf (node-runtime-network-monitor node-runtime) (start-network-event-monitor node-runtime))
         (setf (node-runtime-worker node-runtime)
               (start-reconciliation-worker
                (node-runtime-reconciler node-runtime)
                :before-reconcile (lambda ()
                                    (gr8s.kubelet::reconcile-node-resource-manager (node-runtime-resource-manager node-runtime))
                                    (let ((repair (network-repair-due-p node-runtime)))
                                      (when repair (reconcile-cached-node-network node-runtime))
                                      (reconcile-node-runtime-wireguard-paths node-runtime)
                                      (when (node-runtime-service-lb node-runtime)
                                        (handler-case
                                            (when (gr8s.network:service-packet-gc-compatible-p
                                                   (node-runtime-service-lb node-runtime))
                                              (gr8s.network:sweep-service-packet-state
                                               (node-runtime-service-lb node-runtime)))
                                          (error (condition)
                                            (format *error-output* "gr8s: Service flow GC failed: ~A~%" condition))))
                                      ;; Re-run dataplane convergence as a periodic repair, not only on a
                                      ;; new control-plane snapshot or Pod address, so allocations the CNI
                                      ;; plugin added reach the local/host/remote redirect tables for live
                                      ;; Pods even if no event did (podster-6yd). Fail-soft.
                                      (when repair
                                        (handler-case
                                            (converge-node-network-policies node-runtime)
                                          (error (condition)
                                            (format *error-output* "gr8s: NetworkPolicy convergence failed: ~A~%" condition)))))
                                    (handler-case
                                        (converge-host-port-forwarders (node-runtime-host-port-forwarders node-runtime)
                                                                       (node-runtime-store node-runtime))
                                      (error (condition)
                                        (format *error-output* "gr8s: host port convergence failed: ~A~%" condition)))
                                    (handler-case (send-credential-rotations node-runtime)
                                      (error (condition)
                                        (format *error-output* "gr8s: saving refreshed credentials failed: ~A~%" condition)))
                                    (rotate-node-container-logs node-runtime))
                :observer (lambda (pod status) (cache-node-observation node-runtime pod status))))
         (bt:with-lock-held ((node-runtime-lock node-runtime))
           (setf (node-runtime-state node-runtime) :running)
           (bt:condition-notify (node-runtime-state-changed node-runtime)))
         (wait-for-node-runtime-stop node-runtime))
    (when (node-runtime-worker node-runtime)
      (stop-reconciliation-worker (node-runtime-worker node-runtime))
      (setf (node-runtime-worker node-runtime) nil))
    (when (node-runtime-network-monitor node-runtime)
      ;; It sees the stop request within a second of waiting.
      (ignore-errors (bt:join-thread (node-runtime-network-monitor node-runtime)))
      (setf (node-runtime-network-monitor node-runtime) nil))
    (stop-host-port-forwarders (node-runtime-host-port-forwarders node-runtime))
    (stop-host-port-forwarders (node-runtime-node-port-forwarders node-runtime))
    (stop-health-check-servers (node-runtime-health-check-servers node-runtime))
    (let ((proxy-health (node-runtime-proxy-health-server node-runtime)))
      (when (gr8s.network::health-check-server-p proxy-health) (gr8s.network::stop-health-check-server proxy-health))
      (setf (node-runtime-proxy-health-server node-runtime) nil))
    (when (node-runtime-wireguard-path-telemetry node-runtime)
      (stop-wireguard-path-telemetry-dataplane
       (node-runtime-wireguard-path-telemetry node-runtime))
      (setf (node-runtime-wireguard-path-telemetry node-runtime) nil))
    (stop-runtime-deletions (node-runtime-runtime node-runtime))
    (gr8s.kubelet::stop-local-resource-server (node-runtime-pod-resources-server node-runtime))
    (gr8s.kubelet::stop-device-plugin-manager (node-runtime-device-plugin-manager node-runtime))))

(defun call-with-agent-cni-server
    (node-runtime function &key operations)
  "Run FUNCTION with the agent CNI server listening on the managed-containerd socket,
dispatching each request to OPERATIONS when supplied or else to the node runtime's current
operations. Stops the server on exit. Errors when the agent is not managed."
  (let ((manager (node-runtime-manager node-runtime)))
    (unless manager
      (error "the agent CNI service requires managed containerd"))
    (let ((server
            (start-agent-cni-server
             (managed-containerd-agent-cni-socket-path manager)
             (lambda (request)
               (if operations
                   (handle-agent-cni-request request :operations operations)
                   (handle-node-runtime-cni node-runtime request))))))
      (unwind-protect
           (funcall function)
        (stop-agent-cni-server server)))))

(defun gr8-ask-pod-p (pod)
  "True when POD is a gr8 run whose user is asked about a host its policy refuses."
  (equal "true" (gethash "gr8s.io/gr8-ask" (gr8s.network::np-pod-labels pod))))

(defun gr8-refuse-label (host)
  "The label gr8 puts on its run's Pod when the user says no to HOST (podster-3zu0): a
digest, so any name makes a valid label key."
  (format nil "gr8s.io/refuse-~(~A~)"
          (subseq (ironclad:byte-array-to-hex-string
                   (ironclad:digest-sequence :sha256 (babel:string-to-octets (string-downcase host) :encoding :utf-8)))
                  0 16)))

(defun gr8-refused-p (pod host)
  "True when the user of gr8 run POD said no to HOST."
  (equal "true" (gethash (gr8-refuse-label host) (gr8s.network::np-pod-labels pod))))

(defun report-egress-refusal (stream peer host address port rule)
  "Log a refused egress connection to STREAM; otherwise the client just sees a reset.
The host is the one the workload asked for, so it is escaped (FLOW-PRINTABLE-TEXT)
and can't forge a log line or carry a terminal control sequence (podster-g4nm.41)."
  (format stream "gr8s egress proxy refused ~A -> ~A (~A) port ~A~@[ by rule ~A~]~%"
          peer (if host (flow-printable-text (princ-to-string host)) "an unnamed host")
          (if address (flow-printable-text (princ-to-string address)) "no address") port
          (and rule (or (gr8s.network::cnp-rule-name rule) "unnamed"))))

(defun call-with-service-lb (node-runtime function)
  "Bring up the in-kernel ClusterIP socket load balancer for the agent's
lifetime, then run FUNCTION.  Must run inside the managed-containerd scope so
the bpffs is mounted.  On any failure the dataplane stays NIL and the
control-plane userspace proxy continues to serve Services, so this never blocks
the node from starting."
  (let* ((manager (node-runtime-manager node-runtime))
         (disabled (let ((v (uiop:getenv "GR8S_DISABLE_SERVICE_LB")))
                     (and v (string= v "1"))))
         (pin-directory
           (and manager (not disabled)
                (namestring (merge-pathnames
                             "service-lb/"
                             (uiop:ensure-directory-pathname
                              (managed-containerd-bpf-directory manager))))))
         (dataplane
           (and pin-directory
                ;; The node cgroup2 root whose subtree holds the Pod processes.
                (try-start-service-lb-dataplane
                 "/sys/fs/cgroup" pin-directory
                 :packet-services
                 (when (equal "1" (uiop:getenv "GR8S_ENABLE_PACKET_SERVICES"))
                   (if (equal "1" (uiop:getenv "GR8S_PREPARE_PACKET_SERVICES_V2"))
                       :v2 t))))))
    (when dataplane
      (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
        (setf (node-runtime-service-risk-ready-revision node-runtime) nil
              (node-runtime-service-selection-ready-revision node-runtime) nil
              (node-runtime-service-selection-grant-digest node-runtime) nil))
      (setf (node-runtime-service-lb node-runtime) dataplane
            (node-runtime-service-lb-controller node-runtime)
            (make-service-lb-controller (node-runtime-store node-runtime) dataplane
                                        (node-runtime-node-name node-runtime)
                                        :endpoint-steerer
                                        (lambda (endpoints)
                                          (steer-service-endpoints
                                           node-runtime endpoints))))
      (publish-node-runtime-service-nat-inventory
       node-runtime (node-runtime-network node-runtime) :reset-readiness t))
    (handler-case
        (setf (node-runtime-gateway-steering node-runtime) (start-gateway-steering))
      (error (condition)
        (format *error-output* "gr8s: Gateway listener steering unavailable: ~A~%" condition)))
    (when (node-runtime-service-lb node-runtime)
      (handler-case
          (multiple-value-bind (proxy steering gate)
              (gr8s.controllers::start-node-egress-proxy
               (lambda (peer host address port)
                 ;; The view's four parts, profiles too: with three, every decision
                 ;; signalled and every captured connection was reset (podster-uevw).
                 (destructuring-bind (&optional ip-map specs cluster-policies profiles sandbox-profiles namespace-labels)
                     (node-runtime-egress-view node-runtime)
                   (declare (ignore profiles sandbox-profiles namespace-labels))
                   (let ((pod (and ip-map (gethash peer ip-map))))
                     (if pod
                         (gr8s.network::egress-connection-verdict pod specs cluster-policies host address port)
                         (values nil nil)))))
               (lambda (client)
                 ;; A Pod the policy doesn't capture may resolve anything; one a
                 ;; SecurityProfile captures without domain rules resolves as before.
                 ;; One with a hostname allowlist resolves only its names, and to
                 ;; synthetic addresses (podster-wv1w.8).
                 (destructuring-bind (&optional ip-map specs cluster-policies profiles sandbox-profiles namespace-labels)
                     (node-runtime-egress-view node-runtime)
                   (declare (ignore specs profiles sandbox-profiles namespace-labels))
                   (let ((pod (and ip-map (gethash client ip-map))))
                     (if (and pod (gr8s.network::pod-egress-synthetic-p pod cluster-policies))
                         (values (gr8s.network::pod-egress-allowed-domains pod cluster-policies) t
                                 (gr8-ask-pod-p pod))
                         :all))))
               :ask (lambda (peer)
                      ;; A run whose user is at its terminal asks them (podster-3zu0).
                      (let* ((ip-map (first (node-runtime-egress-view node-runtime)))
                             (pod (and ip-map (gethash peer ip-map))))
                        (and pod (gr8-ask-pod-p pod))))
               ;; Pods' resolvers try the node's search domains first; the gate
               ;; mustn't hold a connection to such a guess for the user (podster-vrfu).
               :search-suffixes (ignore-errors (nth-value 1 (gr8s.kubelet::read-host-pod-dns-configuration)))
               :refused (lambda (peer host)
                          (let* ((ip-map (first (node-runtime-egress-view node-runtime)))
                                 (pod (and ip-map (gethash peer ip-map))))
                            (and pod (gr8-refused-p pod host))))
               :report (lambda (peer host address port allowed rule)
                         (unless allowed (report-egress-refusal *error-output* peer host address port rule)))
               :inject (lambda (peer host scheme)
                         (node-runtime-egress-injector node-runtime peer host scheme))
               ;; Which program in a gr8 sandbox may reach a host (podster-wv1w.13).
               :binaries (lambda (peer peer-port host)
                           (node-runtime-binary-verdict node-runtime peer peer-port host))
               ;; A SecurityProfile's SSH key for the host, through the bastion (podster-wv1w.31).
               :ssh (lambda (peer host port) (node-runtime-ssh node-runtime peer host port))
               ;; A SecurityProfile's client certificate for the host (podster-wv1w.32).
               :client-certificate (lambda (peer host)
                                     (node-runtime-client-certificate node-runtime peer host))
               ;; A gr8 run reaches the API server by a name of its own (podster-1prn).
               :upstream-trust (lambda (peer host) (node-runtime-cluster-upstream node-runtime peer host))
               ;; ... and the cluster's registry, followed as its Service changes (podster-zouh).
               :fixed-names (lambda (name) (node-runtime-fixed-name node-runtime name))
               ;; The hosts a refused stand-in's credentials are for (podster-wv1w.12).
               :bindings (lambda (peer)
                           (destructuring-bind (&optional ip-map specs cluster-policies profiles &rest more)
                               (node-runtime-egress-view node-runtime)
                             (declare (ignore specs cluster-policies more))
                             (let ((pod (and ip-map (gethash peer ip-map))))
                               (and pod (gr8s.network::pod-credential-hosts pod profiles)))))
               ;; A gr8 sandbox's TLS is terminated and each request seen, as its
               ;; SandboxProfile says (podster-wv1w.11).
               :inspect (lambda (peer host)
                          (destructuring-bind (&optional ip-map specs cluster-policies profiles sandbox-profiles namespace-labels)
                              (node-runtime-egress-view node-runtime)
                            (declare (ignore specs cluster-policies profiles))
                            (let ((pod (and ip-map (gethash peer ip-map))))
                              (and pod (gr8s.network::gr8-sandbox-inspection
                                        pod sandbox-profiles host namespace-labels)))))
               :mint (let ((minter nil) (ca nil))
                       (lambda (host)
                         (multiple-value-bind (key certificate)
                             (gr8s.controllers::egress-ca-material (node-runtime-store node-runtime))
                           (when key
                             (unless (and minter (equalp ca (pure-tls::x509-certificate-raw-der certificate)))
                               (setf minter (gr8s.controllers::make-egress-leaf-minter key certificate)
                                     ca (pure-tls::x509-certificate-raw-der certificate)))
                             (funcall minter host))))))
            (setf (node-runtime-egress-proxy node-runtime) proxy
                  (node-runtime-egress-steering node-runtime) steering
                  (node-runtime-egress-dns-gate node-runtime) gate))
        (error (condition)
          (format *error-output* "gr8s: egress proxy unavailable; captured Pods reach nothing by name: ~A~%"
                  condition)))
      ;; A SecurityProfile's signing key, for the Pods it selects (podster-0ii.4).
      (handler-case
          (setf (node-runtime-signing-agent node-runtime)
                (gr8s.controllers::start-signing-agent
                 (lambda (pid) (node-runtime-signing node-runtime pid))))
        (error (condition)
          (format *error-output* "gr8s: signing agent unavailable; SigningKey rules sign nothing: ~A~%"
                  condition))))
    (unwind-protect
         (funcall function)
      (when (node-runtime-gateway-controller node-runtime)
        (ignore-errors (stop-gateway-controller (node-runtime-gateway-controller node-runtime)))
        (setf (node-runtime-gateway-controller node-runtime) nil))
      (when (node-runtime-gateway-steering node-runtime)
        (ignore-errors (stop-gateway-steering (node-runtime-gateway-steering node-runtime)))
        (setf (node-runtime-gateway-steering node-runtime) nil))
      (ignore-errors (gr8s.controllers::stop-egress-dns-gate (node-runtime-egress-dns-gate node-runtime)))
      (ignore-errors (gr8s.controllers::stop-egress-steering (node-runtime-egress-steering node-runtime)))
      (ignore-errors (gr8s.controllers::stop-egress-proxy (node-runtime-egress-proxy node-runtime)))
      (when (node-runtime-signing-agent node-runtime)
        (ignore-errors (gr8s.controllers::stop-signing-agent (node-runtime-signing-agent node-runtime)))
        (setf (node-runtime-signing-agent node-runtime) nil))
      (when (node-runtime-egress-proxy node-runtime) (gr8s.network::remove-egress-synthetic-route))
      (setf (node-runtime-egress-steering node-runtime) nil (node-runtime-egress-proxy node-runtime) nil)
      (when (node-runtime-service-lb node-runtime)
        (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
          (setf (node-runtime-service-risk-ready-revision node-runtime) nil
                (node-runtime-service-selection-ready-revision node-runtime) nil
                (node-runtime-service-selection-grant-digest node-runtime) nil))
        ;; Endpoint guards hold these same maps. Keep the canonical pins so a
        ;; clean agent restart reopens them rather than creating disconnected
        ;; Service tables while existing endpoint links still use the old ones.
        (ignore-errors (stop-service-lb-dataplane (node-runtime-service-lb node-runtime) :remove-pins nil))
        (setf (node-runtime-service-lb node-runtime) nil
              (node-runtime-service-lb-controller node-runtime) nil)))))

(defun call-with-node-runtime-services (node-runtime)
  "Run the agent body with the services its runtime needs layered around it: for managed
containerd, the Service LB, agent CNI server and DNS server; for unmanaged containerd,
just the DNS server; for any other runtime, nothing."
  (let* ((store (node-runtime-store node-runtime))
         (serve-zones (node-runtime-dns-serve-zones node-runtime))
         ;; This node's own gateway-serving address: what served external-zone
         ;; hostnames resolve to, and where the authoritative listener binds.
         (node-address (and serve-zones
                            (ignore-errors (containerd-node-address (node-runtime-runtime node-runtime)))))
         (resolver (make-cluster-dns-resolver store :serve-zones serve-zones :node-address node-address))
         (inner (lambda () (run-node-runtime-body node-runtime)))
         ;; With external zones configured, also expose an authoritative-only DNS
         ;; listener on the node's own address, so an upstream resolver can forward
         ;; the served zone to it (podster-iga); it refuses everything else.
         (body (if (and serve-zones node-address)
                   (lambda ()
                     (ensure-node-dns-firewall)
                     (call-with-dns-server
                      inner :address node-address :port 53 :upstreams nil
                      :resolver (make-external-zone-dns-resolver store serve-zones node-address)))
                   inner)))
    (if (containerd-runtime-p (node-runtime-runtime node-runtime))
        (if (node-runtime-manager node-runtime)
            (call-with-service-lb
             node-runtime
             (lambda ()
               (call-with-flow-collector
                node-runtime (managed-containerd-bpf-directory (node-runtime-manager node-runtime))
                (lambda ()
                  (call-with-agent-cni-server
                   node-runtime
                   (lambda () (call-with-dns-server body :address *node-gateway-address*
                                                    :forward-rules (node-runtime-dns-forward-rules node-runtime)
                                                    :resolver resolver
                                                    :starter #'gr8s.network::start-name-recording-dns-server)))))))
            (call-with-dns-server body :address *node-gateway-address*
                                       :forward-rules (node-runtime-dns-forward-rules node-runtime)
                                       :resolver resolver
                                       :starter #'gr8s.network::start-name-recording-dns-server))
        (funcall body))))

(defun call-with-external-cni-dns-gateway
    (node-runtime function &key (ensure #'ensure-node-gateway) (remove #'remove-node-gateway))
  "Keep only gr8s's node-local DNS address while external plugins own Pod networking.
The gateway exists before the DNS listener starts and is removed after that listener
stops, including when the agent body exits with an error. Native mode continues to
create and retain the same gateway according to its durable IPAM leases."
  (if (and (node-runtime-manager node-runtime)
           (string= "external"
                    (managed-containerd-cni-mode (node-runtime-manager node-runtime))))
      (unwind-protect
           (progn (funcall ensure) (funcall function))
        (funcall remove))
      (funcall function)))

(defun node-runtime-thread-main (node-runtime)
  "The node-runtime thread's entry point: run the agent under managed containerd and its
services, cleaning up the node gateway on exit. Records any error and the final :failed or
:stopped state on the runtime, notifying waiters either way."
  (handler-case
      (unwind-protect
           (call-with-managed-containerd
            (node-runtime-manager node-runtime)
            (lambda ()
              (call-with-external-cni-dns-gateway
               node-runtime (lambda () (call-with-node-runtime-services node-runtime)))))
        (cleanup-node-runtime-gateway node-runtime))
    (error (condition)
      (bt:with-lock-held ((node-runtime-lock node-runtime))
        (setf (node-runtime-error node-runtime) condition
              (node-runtime-state node-runtime) :failed)
        (bt:condition-notify (node-runtime-state-changed node-runtime)))))
  (bt:with-lock-held ((node-runtime-lock node-runtime))
    (unless (eq :failed (node-runtime-state node-runtime))
      (setf (node-runtime-state node-runtime) :stopped))
    (bt:condition-notify (node-runtime-state-changed node-runtime))))

(defun start-node-runtime (node-runtime)
  "Start NODE-RUNTIME's agent thread and block until it is running, returning the runtime.
Idempotent while already running; re-signals the stored error if a previous start failed.
Wires the containerd Pod lister to hide Pods already in a terminal phase."
  (let ((runtime (node-runtime-runtime node-runtime)) (store (node-runtime-store node-runtime)))
    (when (typep runtime 'containerd-runtime)
      (setf (containerd-runtime-pod-lister runtime)
            (lambda ()
              (remove-if (lambda (pod)
                           (terminal-pod-phase-p
                            (with-store-lock (store)
                              (gethash (pod-uid pod) (pod-store-pod-observed-phases store)))))
                         (list-pods store))))))
  (bt:with-lock-held ((node-runtime-lock node-runtime))
    (case (node-runtime-state node-runtime)
      (:running (return-from start-node-runtime node-runtime))
      (:starting)
      (:failed (error (node-runtime-error node-runtime)))
      (:stopped
       (setf (node-runtime-state node-runtime) :starting
             (node-runtime-stop-requested node-runtime) nil
             (node-runtime-error node-runtime) nil
             (node-runtime-thread node-runtime)
             (bt:make-thread
              (lambda () (node-runtime-thread-main node-runtime))
              :name "gr8s node runtime"))))
    (loop while (eq :starting (node-runtime-state node-runtime))
          do (bt:condition-wait
              (node-runtime-state-changed node-runtime)
              (node-runtime-lock node-runtime)))
    (when (eq :failed (node-runtime-state node-runtime))
      (error (node-runtime-error node-runtime))))
  node-runtime)

(defun stop-node-runtime (node-runtime)
  "Request NODE-RUNTIME stop and wait for its thread to exit, returning NIL. Cancels all
in-flight node operations and stops the volume-reclaim queue (replacing it, since a
runtime may start again). Safe to call from the runtime's own thread, where it skips the
join."
  (let ((thread nil))
    (cancel-all-node-operations node-runtime "node runtime stopped")
    ;; A runtime can start again, and a stopped queue can't.
    (work-queue-stop (shiftf (node-runtime-reclaim-queue node-runtime) (make-volume-reclaim-queue)))
    (bt:with-lock-held ((node-runtime-lock node-runtime))
      (when (member (node-runtime-state node-runtime) '(:starting :running))
        (setf (node-runtime-stop-requested node-runtime) t)
        (bt:condition-notify (node-runtime-state-changed node-runtime)))
      (setf thread (node-runtime-thread node-runtime)))
    (when (and thread (not (eq thread (bt:current-thread))))
      (ignore-errors (bt:join-thread thread)))
    (bt:with-lock-held ((node-runtime-lock node-runtime))
      (unless (eq :failed (node-runtime-state node-runtime))
        (setf (node-runtime-state node-runtime) :stopped))))
  nil)

(defun put-assigned-pod (store pod)
  "Persist and index the assigned POD in STORE, returning it. Refuses (by erroring) to
overwrite a different UID still terminating under the same name, and to re-assign a UID
already marked deleting unless the incoming Pod is itself deleting; a later incoming
deletion deadline cannot postpone an earlier one. Holds the store lock."
  (with-store-lock (store)
    (let ((existing (gethash (pod-key (pod-namespace pod) (pod-name pod)) (pod-store-pods store))))
      (when (and existing (not (equal (pod-uid existing) (pod-uid pod))))
        ;; A force delete may free the API name before the old UID's runtime
        ;; cleanup finishes. Keep its durable record until removal completes;
        ;; retry this snapshot rather than overwrite the only recovery record.
        (error 'runtime-error :message "Previous Pod UID is still terminating; retry assignment"))
      (when (and existing (deletion-requested-p existing))
        (unless (deletion-requested-p pod)
          (error 'runtime-error :message "A deleted Pod UID cannot be assigned again"))
        (when (< (pod-deletion-deadline existing) (pod-deletion-deadline pod))
          (let ((old (gethash "metadata" (pod-to-object existing)))
                (new (gethash "metadata" (pod-to-object pod))))
            (setf (gethash "deletionTimestamp" new) (gethash "deletionTimestamp" old)
                  (gethash "deletionGracePeriodSeconds" new) (gethash "deletionGracePeriodSeconds" old))))))
    (persist-pod store pod)
    (index-pod store pod))
  pod)

(defun remove-unassigned-pods (node-runtime assignments
                               &key (on-failure (lambda (pod condition)
                                                  (declare (ignore pod))
                                                  (error condition))))
  "Withdraw each local Pod the server no longer assigns. ON-FAILURE takes the Pod and the condition."
  (let ((assigned-uids (make-hash-table :test #'equal)))
    (dolist (assignment assignments)
      (setf (gethash (slot-value assignment 'gr8s.node.v1::uid)
                     assigned-uids)
            t))
    (dolist (pod (list-pods (node-runtime-store node-runtime)))
      (unless (gethash (pod-uid pod) assigned-uids)
        (handler-case
            (progn
              ;; Serialize with the background reconciler and persist deletion intent
              ;; before CRI calls. A transient removal failure must never turn into
              ;; runtime-ensure recreating an assignment the server has withdrawn.
              (when (pod-finalizers-present-p pod)
                (let ((store (node-runtime-store node-runtime)))
                  (with-store-lock (store)
                    (let ((current (gethash (pod-key (pod-namespace pod) (pod-name pod)) (pod-store-pods store))))
                      (when (and current (equal (pod-uid current) (pod-uid pod)))
                        (let ((copy (copy-core-object (pod-to-object current))))
                          (setf (gethash "finalizers" (gethash "metadata" copy)) #())
                          (update-pod-unlocked store (parse-pod copy) (pod-resource-version current))))))))
              (delete-reconciled-pod (node-runtime-reconciler node-runtime)
                                     (pod-namespace pod) (pod-name pod) :uid (pod-uid pod) :grace-period 0))
          (error (condition) (funcall on-failure pod condition)))))))

(defun withdrawal-durable-p (node-runtime pod)
  "True once POD's deletion can't be lost: its local record is gone or says it is deleting."
  (let* ((store (node-runtime-store node-runtime))
         (current (with-store-lock (store)
                    (gethash (pod-key (pod-namespace pod) (pod-name pod)) (pod-store-pods store)))))
    (or (null current)
        (not (equal (pod-uid current) (pod-uid pod)))
        (deletion-requested-p current))))

(defun parse-node-assignment (assignment)
  "Return ASSIGNMENT's Pod, or NIL after logging one this agent can't read. Its UID stays assigned."
  (handler-case (assignment-pod assignment)
    (error (condition)
      (format *error-output* "gr8s Pod ~A/~A assignment rejected: ~A~%"
              (slot-value assignment 'gr8s.node.v1::namespace)
              (slot-value assignment 'gr8s.node.v1::name) condition)
      nil)))

(defun pod-observed-status-message (pod status &optional events runtime-deleted)
  "Encode real observations, private Event transport and independent physical cleanup acknowledgement."
  (let ((wire-status (copy-core-object status)))
    (when events (setf (gethash "gr8sRuntimeEvents" wire-status) events))
    (make-instance
     'gr8s.node.v1::pod-observed-status
     :namespace (pod-namespace pod) :name (pod-name pod) :uid (pod-uid pod)
     :resource-version (pod-resource-version pod)
     :phase (gethash "phase" status "Unknown") :reason (gethash "reason" status "")
     :message (gethash "message" status "") :pod-ip (gethash "podIP" status "")
     :status-json (gr8s.resources:stringify-to-utf-8-bytes wire-status)
     :runtime-deleted runtime-deleted)))

(defun node-runtime-service-translation-record
    (node-runtime pod status &key (sandbox-id nil sandbox-id-p))
  "Report a lease only for this Pod's actual current sandbox and observed IPv4."
  (let ((ipam (node-runtime-ipam node-runtime))
        (runtime (node-runtime-runtime node-runtime)))
    (when (or (null ipam) (pod-host-network-p pod))
      (return-from node-runtime-service-translation-record nil))
    ;; No CRI operation for ordinary endpoints without private leases.
    (unless (bt:with-lock-held ((node-ipam-lock ipam))
              (plusp (hash-table-count (gr8s.network::node-ipam-service-snat-allocations ipam))))
      (return-from node-runtime-service-translation-record nil))
    (unless sandbox-id-p
      (unless (typep runtime 'containerd-runtime)
        (return-from node-runtime-service-translation-record nil))
      (let ((sandbox (containerd-owned-sandbox runtime (pod-uid pod))))
        (setf sandbox-id (and sandbox (cri-pod-sandbox-info-id sandbox)))))
    (when sandbox-id
      (bt:with-lock-held ((node-ipam-lock ipam))
        (loop for key being the hash-keys of (gr8s.network::node-ipam-service-snat-allocations ipam)
                using (hash-value alias)
              for addresses = (gethash key (node-ipam-allocations ipam))
              for original = (find-if (lambda (value) (not (find #\: value))) addresses)
              for primary = (and original (gr8s.network::node-ipam-address-identity original))
              when (and (equal sandbox-id (car key)) primary
                        (member primary (mapcar #'gr8s.network::service-translation-address-key
                                                (gr8s.network::service-translation-status-addresses status))
                                :test #'equal))
                return (let ((record
                               (json-object "address" alias "podIP" primary
                                            "sandboxID" sandbox-id "interfaceName" (cdr key)
                                            "podUID" (pod-uid pod)
                                            "nodeID" (node-runtime-node-id node-runtime)
                                            "nodeName" (node-runtime-node-name node-runtime)))
                             (generation (gethash key (gr8s.network::node-ipam-incarnations ipam))))
                         (when generation
                           (setf (gethash "incarnationGeneration" record) generation))
                         record))))))

(defparameter *gr8-run-credential-wait-seconds* 30
  "How long a gr8 run's NetworkReady waits for its cluster credential to reach this node
(podster-u7g7). A gr8s that never makes one lets the run go on without it, as before.")

(defun node-runtime-awaited-run-credential (node-runtime pod owner profiles)
  "The name of gr8 run POD's cluster credential while this node lacks it: the
SecurityProfile in PROFILES, the view the egress proxy injects from, or the Secret it
reads the token from. gr8s makes both once the run's namespace exists, which can be
after the sandbox starts, and a kubectl before then was refused (podster-u7g7). NIL
for any other Pod, and once POD is older than *GR8-RUN-CREDENTIAL-WAIT-SECONDS*."
  (let ((name (gr8s.network::gr8-run-cluster-credential owner))
        (namespace (pod-namespace pod)))
    (when name
      (let ((created (gr8s.kube-client::parse-rfc3339
                      (gethash "creationTimestamp" (gethash "metadata" (pod-to-object pod)) ""))))
        (and created
             (< (get-universal-time) (+ created *gr8-run-credential-wait-seconds*))
             (not (and (find-if (lambda (profile)
                                  (and (equal name (gr8s.network::security-profile-spec-name profile))
                                       (equal namespace (gr8s.network::security-profile-spec-namespace profile))))
                                profiles)
                       (ignore-errors
                        (gr8s.resources::get-core-resource (node-runtime-store node-runtime) "secrets" namespace name))))
             name)))))

(defparameter +network-ready-condition+ "gr8s.io/NetworkReady"
  "The readiness gate a Pod names to wait until this node enforces its network policy.")

(defun set-network-ready-condition (node-runtime pod status)
  "Report +NETWORK-READY-CONDITION+ in STATUS when POD's readiness gates name it: True
once the view the node's policy, egress capture and DNS gate were written from maps
POD's address to POD (podster-ae08), and, for a gr8 run labelled to expect its own
SandboxProfile, once this node has it (podster-1npq), and for one with a namespace of
its own, once this node has its cluster credential (podster-u7g7). Returns whether it
is True."
  (when (and (member +network-ready-condition+ (gr8s.kubelet::pod-readiness-gate-types pod) :test #'equal)
             (member (gethash "phase" status) '("Succeeded" "Failed") :test #'equal))
    ;; A finished Pod's stopped sandbox has freed its address (podster-cxbc); its gate
    ;; keeps what it last was instead of waiting for a policy nothing needs now.
    (let ((last (gr8s.kubelet::find-pod-condition
                 (gethash "conditions" (or (pod-observed-status (node-runtime-store node-runtime) pod)
                                           (make-hash-table :test #'equal))
                          #())
                 +network-ready-condition+)))
      (when last
        (setf (gethash "conditions" status)
              (concatenate 'vector (remove +network-ready-condition+ (gethash "conditions" status #())
                                           :test #'equal :key (lambda (condition) (gethash "type" condition)))
                           (vector last)))
        (return-from set-network-ready-condition (equal "True" (gethash "status" last))))))
  (when (member +network-ready-condition+ (gr8s.kubelet::pod-readiness-gate-types pod) :test #'equal)
    (let* ((address (gethash "podIP" status))
           (view (node-runtime-egress-view node-runtime))
           (ip-map (first view))
           (owner (and (stringp address) ip-map (gethash address ip-map)))
           ;; The address is this Pod's in the view, not still a deleted Pod's.
           (written (and owner
                         (equal (gr8s.network::np-pod-name owner) (pod-name pod))
                         (equal (gr8s.network::np-pod-namespace owner) (pod-namespace pod))))
           ;; Read from the store: the view is as old as the last convergence.
           (awaited (and written
                         (gr8s.network::gr8-sandbox-awaited-profile
                          owner
                          (or (ignore-errors (list-core-resources (node-runtime-store node-runtime) "sandboxprofiles"))
                              (fifth view))
                          (or (sixth view) (make-hash-table :test #'equal)))))
           (credential (and written (not awaited)
                            (node-runtime-awaited-run-credential node-runtime pod owner (fourth view))))
           (ready (and written (not awaited) (not credential)))
           (others (remove +network-ready-condition+ (gethash "conditions" status #())
                           :test #'equal :key (lambda (condition) (gethash "type" condition)))))
      (setf (gethash "conditions" status)
            (concatenate 'vector others
                         (vector (cond (ready
                                        (json-object "type" +network-ready-condition+ "status" "True"))
                                       (awaited
                                        (json-object "type" +network-ready-condition+ "status" "False"
                                                     "reason" "SandboxProfilePending"
                                                     "message" (format nil "the node has not yet received this run's SandboxProfile ~A" awaited)))
                                       (credential
                                        (json-object "type" +network-ready-condition+ "status" "False"
                                                     "reason" "ClusterCredentialPending"
                                                     "message" (format nil "the node has not yet received this run's cluster credential ~A" credential)))
                                       (t
                                        (json-object "type" +network-ready-condition+ "status" "False"
                                                     "reason" "NetworkPolicyPending"
                                                     "message" "the node has not yet written this Pod's network policy"))))))
      ready)))

(defun cache-node-observation (node-runtime pod status)
  "Persist actual status and transport Events without confusing runtime deletion with public phase."
  (setf status (copy-core-object status))
  (remhash "gr8sServiceTranslation" status)
  (let ((translation (node-runtime-service-translation-record node-runtime pod status)))
    (when translation (setf (gethash "gr8sServiceTranslation" status) translation)))
  (let* ((store (node-runtime-store node-runtime))
         (before (pod-observed-status store pod))
         (address (gethash "podIP" status))
         (network-ready (set-network-ready-condition node-runtime pod status)))
    (save-pod-observation store pod status)
    ;; A Pod's policy can only be written once it has an address. Policies that
    ;; select it may not change when it gets one, so no snapshot would follow.
    (when (and (stringp address) (plusp (length address))
               (not (equal address (and (hash-table-p before) (gethash "podIP" before)))))
      ;; Other nodes admit this Pod's traffic only once the control plane has its
      ;; address, so report it now rather than at the next status interval.
      (request-status-report)
      (handler-case (converge-node-network-policies node-runtime)
        (error (condition)
          (format *error-output* "gr8s: NetworkPolicy convergence failed: ~A~%" condition)))
      ;; Now written, the Pod may be Ready.
      (when (and (not network-ready) (set-network-ready-condition node-runtime pod status))
        (save-pod-observation store pod status)
        (request-status-report))))
  (let* ((finalization (pod-finalization-state (node-runtime-store node-runtime) pod))
         (message (pod-observed-status-message
                   pod status (runtime-events (node-runtime-runtime node-runtime) (pod-uid pod))
                   (and finalization (gethash "runtimeDeleted" finalization)))))
    (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
      (setf (gethash (pod-uid pod) (node-runtime-observed-statuses node-runtime)) message))
    message))

(defun endpoint-telemetry-message (sandbox interface address counters error)
  "Build an ENDPOINT-TELEMETRY message for one Pod endpoint from its eBPF COUNTERS (any
absent field defaults to 0) and an ERROR string (\"\" on success)."
  (make-instance
   'gr8s.node.v1::endpoint-telemetry
   :sandbox-id sandbox :interface-name interface :pod-ip address
   :allowed-packets (gethash "allowedPackets" counters 0)
   :allowed-bytes (gethash "allowedBytes" counters 0)
   :dropped-packets (gethash "droppedPackets" counters 0)
   :dropped-bytes (gethash "droppedBytes" counters 0)
   :rejected-spoofs (gethash "rejectedSpoofs" counters 0)
   :malformed-packets (gethash "malformedPackets" counters 0)
   :unsupported-packets (gethash "unsupportedPackets" counters 0)
   :policy-drops (gethash "policyDrops" counters 0)
   :error-message error))

(defun node-runtime-endpoint-telemetry (node-runtime counter-reader)
  "Collect per-endpoint firewall telemetry for every local Pod allocation, reading each
one's counters through COUNTER-READER; an endpoint whose counters can't be read yields a
message carrying that error instead of counts. NIL on an unmanaged agent or before IPAM
exists."
  (let ((manager (node-runtime-manager node-runtime))
        (ipam (node-runtime-ipam node-runtime)))
    (when (and manager ipam)
      (let ((allocations
              (bt:with-lock-held ((node-ipam-lock ipam))
                (loop for key being the hash-keys of (node-ipam-allocations ipam)
                        using (hash-value addresses)
                      collect (list (car key) (cdr key) (first addresses)))))
            (root (managed-containerd-bpf-directory manager)))
        (loop for (sandbox interface address) in allocations
              collect (handler-case
                          (endpoint-telemetry-message sandbox interface address
                                                      (funcall counter-reader root sandbox) "")
                        (error (condition)
                          (endpoint-telemetry-message
                           sandbox interface address (make-hash-table :test #'equal)
                           (princ-to-string condition)))))))))

(defun pod-certificate-claim-message (claim)
  "Encode one podCertificate claim plist as its node-protocol message (KEP-4317)."
  (make-instance
   'gr8s.node.v1::pod-certificate-claim
   :name (getf claim :name) :namespace (getf claim :namespace)
   :signer-name (or (getf claim :signer-name) "")
   :pkix-public-key (or (getf claim :pkix-public-key) "")
   :stub-pkcs10-request (or (getf claim :stub-pkcs10-request) "")
   :pod-name (getf claim :pod-name) :pod-uid (getf claim :pod-uid)
   :service-account-name (or (getf claim :service-account-name) "")
   :service-account-uid (or (getf claim :service-account-uid) "")
   :max-expiration-seconds (or (getf claim :max-expiration-seconds) 0)))

(defun wireguard-peer-observation-messages
    (statuses &key network path-state
                    (now (- (get-universal-time) 2208988800)) (fresh-seconds 180))
  "Encode fresh kernel-observed WireGuard sessions as NAT rendezvous evidence."
  (loop for status in statuses
        for handshake = (wireguard-peer-status-latest-handshake-seconds status)
        when (and (= 32 (length (wireguard-peer-status-public-key status)))
                  (not (string= "" (wireguard-peer-status-endpoint-address status)))
                  (<= 1 (wireguard-peer-status-endpoint-port status) 65535)
                  (plusp (wireguard-peer-status-received-bytes status))
                  (<= 0 (- now handshake) fresh-seconds))
          collect
          (let* ((route
                   (and network
                        (find (wireguard-peer-status-public-key status)
                              (coerce (gethash "routes" network #()) 'list)
                              :test #'equalp
                              :key (lambda (candidate)
                                     (ignore-errors
                                       (ag-grpc:base64-decode
                                        (gethash "wireguardPublicKey" candidate "")))))))
                 (peer (and route path-state
                            (gethash (gethash "nodeID" route)
                                     (wireguard-path-state-peers path-state))))
                 (observation
                   (and peer (wireguard-peer-path-state-selected peer)
                        (wireguard-observation-for-endpoint
                         peer (wireguard-peer-path-state-selected peer)))))
            (make-instance
             'gr8s.node.v1::wireguard-peer-observation
             :peer-public-key (wireguard-peer-status-public-key status)
             :address (wireguard-peer-status-endpoint-address status)
             :port (wireguard-peer-status-endpoint-port status)
             :latest-handshake-unix-seconds handshake
             :received-bytes (wireguard-peer-status-received-bytes status)
             :path-score (if observation
                             (steering-bounded-integer
                              (wireguard-path-score observation) 10000 10000)
                             10000)
             :healthy (and observation (wireguard-path-healthy-p observation))
             :active-flows (if observation
                               (steering-bounded-integer
                                (wireguard-path-observation-passive-active-flows
                                 observation)
                                1000)
                               0)))))

(defun node-runtime-service-receiver-report
    (node-runtime &key (lookup #'whistler/loader:map-lookup))
  "Report only current local v2 receivers proven by both pinned owner rows.
The revision is zero when risk inventory or owner readback is unavailable."
  (handler-case
      (let* ((revision (node-runtime-received-revision node-runtime))
             (network (node-runtime-network node-runtime))
             (dataplane (node-runtime-service-lb node-runtime))
             (owners (and dataplane (service-lb-map dataplane "gr8s_nat_id_v2"))))
        (unless (and network owners (node-runtime-local-risk-ready-p node-runtime))
          (return-from node-runtime-service-receiver-report (values nil 0)))
        (let ((receivers
                (loop for record in
                      (gr8s.network::service-nat-ready-local-receivers
                       owners (gethash "serviceTranslations" network #())
                       (node-runtime-node-id node-runtime) :lookup lookup)
                      for rows = (gr8s.network::service-nat-identity-rows record)
                      collect (make-instance 'gr8s.node.v1::service-receiver-proof
                                             :pod-uid (gethash "podUID" record)
                                             :incarnation (subseq (cdar rows) 8 24)))))
          (if (and (= revision (node-runtime-received-revision node-runtime))
                   (node-runtime-local-risk-ready-p node-runtime))
              (values receivers revision)
              (values nil 0))))
    (error () (values nil 0))))

(defvar *runtime-handlers-report* nil
  "The last CRI Status handler report, as (time handlers present supplemental-groups-policy).")

(defparameter +runtime-handlers-refresh-seconds+ 60
  "How often the runtime's handler features are asked for again; they change only with the runtime.")

(defun node-runtime-handlers-report (node-runtime)
  "(handlers present supplemental-groups-policy) for the node's report: RuntimeHandlerReport
messages from containerd's CRI Status, asked at most once a minute; nothing is reported when
the runtime isn't containerd or can't be asked."
  (let ((runtime (node-runtime-runtime node-runtime)) (now (get-universal-time))
        (cached *runtime-handlers-report*))
    (cond
      ((not (containerd-runtime-p runtime)) (list nil nil nil))
      ((and cached (< (- now (first cached)) +runtime-handlers-refresh-seconds+)) (rest cached))
      (t
       (let ((report
               (handler-case
                   (multiple-value-bind (handlers supplemental)
                       (gr8s.runtime.containerd::cri-runtime-handlers (gr8s.runtime.containerd::containerd-runtime-socket-path runtime))
                     (list (mapcar (lambda (handler)
                                     (destructuring-bind (name recursive user-namespaces) handler
                                       (make-instance 'gr8s.node.v1::runtime-handler-report
                                                      :name name :recursive-read-only-mounts recursive
                                                      :user-namespaces user-namespaces)))
                                   handlers)
                           t supplemental))
                 (error () nil))))
         (if report
             (progn (setf *runtime-handlers-report* (cons now report)) report)
             (list nil nil nil)))))))

(defun node-runtime-status (node-runtime &key (counter-reader #'read-cni-policy-counters))
  "Build the node's NODE-STATUS heartbeat: observation timestamp, pending podCertificate
claims, registered CSI drivers (rescanned here, on this thread, so a slow driver can't
delay the heartbeat), the observed status of each assigned Pod, and endpoint telemetry.
Prunes cache entries for UIDs no longer assigned, never reports a status for an older
resource version than the one assigned, and retains a final \"Deleted\" acknowledgement
while the server still assigns that UID at that version."
  (let ((pods (list-pods (node-runtime-store node-runtime)))
        (receiver-report (multiple-value-list
                          (node-runtime-service-receiver-report node-runtime)))
        (handlers-report (node-runtime-handlers-report node-runtime))
        ;; A scan that failed reports nothing, rather than no volumes in use.
        (volumes-report (if (containerd-runtime-p (node-runtime-runtime node-runtime))
                            (handler-case (list (gr8s.kubelet::csi-volumes-in-use) t)
                              (error (condition)
                                (format *error-output* "gr8s CSI volume scan failed: ~A~%" condition)
                                (list nil nil)))
                            (list nil nil))))
    (make-instance
     'gr8s.node.v1::node-status
     :gateway-report-present t
     :gateways (bt:with-lock-held ((node-runtime-apply-lock node-runtime))
                 (when (and (node-runtime-gateway-synchronized-p node-runtime)
                            (node-runtime-gateway-controller node-runtime))
                   (gr8s.controllers::gateway-controller-observations
                    (node-runtime-gateway-controller node-runtime))))
     :service-receivers (first receiver-report)
     :service-receiver-revision (second receiver-report)
     :service-receiver-report-present t
     :observed-at-unix-nanos (* (- (get-universal-time) 2208988800) 1000000000)
     :resource-capacity (gr8s.kubelet::node-resource-capacity-entries (node-runtime-resource-manager node-runtime))
     :resource-allocatable (gr8s.kubelet::node-resource-capacity-entries (node-runtime-resource-manager node-runtime) :allocatable t)
     :device-plugin-resources
     (gr8s.kubelet::device-plugin-resource-entries (node-runtime-device-plugin-manager node-runtime))
     :device-plugin-capacity
     (gr8s.kubelet::device-plugin-capacity-entries (node-runtime-device-plugin-manager node-runtime))
     :pod-certificate-requests
     (mapcar #'pod-certificate-claim-message
             (node-pending-pod-certificate-claims (node-runtime-store node-runtime)))
     :csi-drivers
     (when (containerd-runtime-p (node-runtime-runtime node-runtime))
       ;; Reporting runs on its own thread, so a slow driver can't delay heartbeats.
       (handler-case (scan-csi-plugin-registry)
         (error (condition) (format *error-output* "gr8s CSI registry scan failed: ~A~%" condition)))
       ;; KEP-4876: drivers that ask are asked again for their volume count.
       (handler-case (gr8s.kubelet::refresh-csi-plugin-allocatable (node-runtime-store node-runtime))
         (error (condition) (format *error-output* "gr8s CSI allocatable refresh failed: ~A~%" condition)))
       (csi-driver-registrations))
     :runtime-handlers (first handlers-report)
     :runtime-handlers-present (second handlers-report)
     :supplemental-groups-policy (third handlers-report)
     :volumes-in-use (first volumes-report)
     :volumes-in-use-present (second volumes-report)
     :volume-expansions
     (when (containerd-runtime-p (node-runtime-runtime node-runtime))
       ;; Drivers with requiresRepublish get their volumes published again, with fresh tokens.
       (handler-case (gr8s.kubelet::republish-csi-volumes (node-runtime-store node-runtime) pods)
         (error (condition) (format *error-output* "gr8s CSI volume republish failed: ~A~%" condition)))
       (handler-case
           (loop for (name capacity claim-uid error infeasible)
                   in (gr8s.kubelet::expand-csi-volumes (node-runtime-store node-runtime))
                 collect (make-instance 'gr8s.node.v1::volume-expansion
                                        :persistent-volume name :claim-uid claim-uid :capacity capacity
                                        :error (or error "") :infeasible (not (null infeasible))))
         (error (condition) (format *error-output* "gr8s CSI volume expansion failed: ~A~%" condition) nil)))
     :wireguard-peer-observations
     (handler-case
         (wireguard-peer-observation-messages
          (read-wireguard-peer-statuses)
          :network (node-runtime-network node-runtime)
          :path-state (node-runtime-wireguard-path-state node-runtime))
       (error () nil))
     :pods
     (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
       ;; Prune deleted UIDs and never publish a cache entry for an older Pod
       ;; resource version while its replacement is still reconciling.
       (let ((uids (union (mapcar #'pod-uid pods)
                          (loop for uid being the hash-keys of (node-runtime-assigned-versions node-runtime)
                                collect uid) :test #'equal)))
         (maphash (lambda (uid message)
                    (declare (ignore message))
                    (unless (member uid uids :test #'string=)
                      (remhash uid (node-runtime-observed-statuses node-runtime))))
                  (node-runtime-observed-statuses node-runtime)))
       (append
        (loop for pod in pods
             for message = (gethash (pod-uid pod) (node-runtime-observed-statuses node-runtime))
             when (and message
                       (string= (pod-resource-version pod)
                                (slot-value message 'gr8s.node.v1::resource-version)))
               collect message)
        ;; Local desired state disappears after runtime removal. Retain the
        ;; final acknowledgement while the server still assigns this UID/RV.
        (loop for uid being the hash-keys of (node-runtime-assigned-versions node-runtime)
                using (hash-value version)
              for message = (gethash uid (node-runtime-observed-statuses node-runtime))
              when (and message (not (find uid pods :key #'pod-uid :test #'equal))
                        (equal "Deleted" (slot-value message 'gr8s.node.v1::reason))
                        (equal version (slot-value message 'gr8s.node.v1::resource-version)))
                collect message)))
     :endpoints (node-runtime-endpoint-telemetry node-runtime counter-reader))))

(defun node-runtime-wireguard-key-path (node-runtime)
  "Return the node-local WireGuard private-key path outside runtime state."
  (merge-pathnames
   "wireguard.key"
   (uiop:pathname-parent-directory-pathname
    (node-runtime-state-directory node-runtime))))

(defun node-runtime-wireguard-metrics-text (node-runtime)
  "Read and render this runtime's selected WireGuard overlay telemetry."
  (let ((network (bt:with-lock-held ((node-runtime-network-lock node-runtime))
                   (node-runtime-network node-runtime)))
        (key-path (node-runtime-wireguard-key-path node-runtime)))
    (concatenate
     'string
     (wireguard-metrics-text
      network (or (node-runtime-node-name node-runtime) "")
      :key-age-reader
      (lambda ()
        (let ((written (and (probe-file key-path) (file-write-date key-path))))
          (and written (max 0 (- (get-universal-time) written))))))
     (wireguard-path-metrics-text
      (node-runtime-wireguard-path-state node-runtime)
      (or (node-runtime-node-name node-runtime) "")))))

(defparameter +deletion-timestamp-octets+ (trivial-utf-8:string-to-utf-8-bytes "\"deletionTimestamp\"")
  "The JSON key a deleting Pod's metadata carries, as octets.")

(defun assignment-may-be-deleting-p (assignment)
  "True unless ASSIGNMENT's Pod certainly has no deletionTimestamp: it is flagged deleting, or
its JSON mentions the key anywhere. Finding that out costs a byte search, not a parse."
  (or (slot-value assignment 'gr8s.node.v1::deleting)
      (search +deletion-timestamp-octets+ (slot-value assignment 'gr8s.node.v1::pod-json))))

(defun receive-node-snapshot-intent (node-runtime snapshot)
  "Persist exact urgent deletion intent before cancelling creation or waiting for runtime I/O."
  ;; Parse every assignment that may be deleting before changing any local intent; only those carry
  ;; intent to persist here, and parsing all of every snapshot made a burst quadratic. One
  ;; that can't be read stays assigned, so its running Pod isn't mistaken for a withdrawn one.
  (let* ((assignments (slot-value snapshot 'gr8s.node.v1::pods))
         (pods (remove nil (mapcar #'parse-node-assignment
                                   (remove-if-not #'assignment-may-be-deleting-p assignments))))
         (listed (let ((uids (make-hash-table :test #'equal)))
                   (dolist (assignment assignments uids)
                     (setf (gethash (slot-value assignment 'gr8s.node.v1::uid) uids) t))))
         (revision (slot-value snapshot 'gr8s.node.v1::revision))
         (urgent nil))
    (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
      (when (< revision (node-runtime-received-revision node-runtime))
        (return-from receive-node-snapshot-intent nil))
      (dolist (existing (list-pods (node-runtime-store node-runtime)))
        (let ((assigned (find (pod-uid existing) pods :key #'pod-uid :test #'equal)))
          (when (if assigned
                    (deletion-requested-p assigned)
                    (not (gethash (pod-uid existing) listed)))
            (handler-case
                (let ((projected
                        (if assigned
                            ;; Preserve the server's RV, timestamp and grace.
                            ;; Existing earlier deadlines cannot be extended.
                            (put-assigned-pod (node-runtime-store node-runtime) assigned)
                            (mark-pod-deleting (node-runtime-store node-runtime)
                                               (pod-namespace existing) (pod-name existing)
                                               :uid (pod-uid existing) :grace-period 0))))
                  (when (pod-runtime-cleanup-pending-p (node-runtime-store node-runtime) projected)
                    (pushnew (pod-uid projected) urgent :test #'equal)))
              (kubernetes-error (condition)
                ;; An independently completed deletion or replacement is not
                ;; authority to cancel the new UID that now owns this name.
                (unless (member (kubernetes-error-status-code condition) '(404 409))
                  (error condition)))))))
      ;; A failed persist never publishes the revision or cancels CRI. A retry
      ;; may repeat already durable deletion intent, but cannot undo it.
      (setf (node-runtime-received-revision node-runtime) revision)
      (let ((received (make-hash-table :test #'equal)))
        (dolist (assignment assignments)
          (setf (gethash (slot-value assignment 'gr8s.node.v1::uid) received)
                (cons (slot-value assignment 'gr8s.node.v1::resource-version)
                      (slot-value assignment 'gr8s.node.v1::deleting))))
        (setf (node-runtime-received-assignments node-runtime) received)))
    (when urgent
      (prioritize-reconciler-deletions (node-runtime-reconciler node-runtime) urgent))
    (not (null urgent))))

(defun node-snapshot-superseded-p (node-runtime snapshot)
  "True once a snapshot newer than SNAPSHOT has been received."
  (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
    (< (slot-value snapshot 'gr8s.node.v1::revision) (node-runtime-received-revision node-runtime))))

(defun ensure-node-snapshot-current (node-runtime snapshot)
  "Fence obsolete application before it can create another Pod or acknowledge a revision."
  (when (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
          (< (slot-value snapshot 'gr8s.node.v1::revision)
             (node-runtime-received-revision node-runtime)))
    (error 'pod-reconciliation-superseded)))

(defun ensure-node-snapshot-assigns-pod (node-runtime snapshot pod)
  "Fence obsolete application before it creates POD, unless the newest snapshot received
assigns POD exactly as SNAPSHOT does. A burst of Pod writes sends a snapshot per write, each
only adding Pods; abandoning the pass at each would restart it from its first Pod while the
burst lasts (podster-1n03). Acknowledgement is still fenced by ENSURE-NODE-SNAPSHOT-CURRENT."
  (when (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
          (and (< (slot-value snapshot 'gr8s.node.v1::revision)
                  (node-runtime-received-revision node-runtime))
               (not (equal (gethash (pod-uid pod) (node-runtime-received-assignments node-runtime))
                           (cons (pod-resource-version pod) (deletion-requested-p pod))))))
    (error 'pod-reconciliation-superseded)))

(defvar *node-network-policy-lock* (bt:make-lock "gr8s node network policy")
  "Serializes writes of Pods' policies from snapshots and from new Pod addresses.")

(defun converge-node-network-policies (node-runtime)
  "Write each local Pod's resolved NetworkPolicy into its pinned maps (data only; its
guards enforce it, no recompile or re-attach). Runs for every snapshot, so removing the
last policy opens a Pod again, and when a Pod gets its address. Fail-soft: never aborts
snapshot application."
  (bt:with-lock-held (*node-network-policy-lock*)
    (converge-node-network-policies-unlocked node-runtime)))

(defun converge-node-network-policies-unlocked
    (node-runtime &key (policy-converger #'converge-pod-network-policies))
  "Write every local Pod's dataplane into its pinned maps, with the caller holding
*node-network-policy-lock*: the same-node Pod->Pod delivery table and the Pod->host
redirect table (each populated first and independently, since the NetworkPolicy
resolution below can throw on an unsupported policy), then the resolved NetworkPolicy in
both directions. Native mode reloads IPAM first to pick up allocations the
out-of-process CNI plugin added. External mode uses the durable endpoint registry
written after chained CNI ADD and deliberately skips native-veth delivery maps.
A no-op unless the agent is managed with a store and known endpoints."
  (let ((manager (node-runtime-manager node-runtime))
        (ipam (node-runtime-ipam node-runtime))
        (store (node-runtime-store node-runtime)))
    (when (and manager store)
      ;; The out-of-process CNI plugin persists every allocation to the ipam file;
      ;; reload it so the dataplane tables below cover Pods added since the agent's
      ;; ipam was opened, not only those present at startup (podster-6yd).
      (when ipam (ignore-errors (reload-node-ipam-allocations ipam)))
      (let* ((root (managed-containerd-bpf-directory manager))
             (native-p (string= "native" (managed-containerd-cni-mode manager)))
             (endpoints
               (if native-p
                   (when ipam
                     (bt:with-lock-held ((node-ipam-lock ipam))
                       (loop for key being the hash-keys of (node-ipam-allocations ipam)
                               using (hash-value addresses)
                             collect (list (car key) (cdr key) (first addresses)))))
                   (node-runtime-external-cni-endpoint-list node-runtime))))
        ;; Same-node Pod->Pod delivery table (epic podster-pnd): every local Pod
        ;; gets the node-wide {dest IP -> ifindex/MAC} table so the egress guard
        ;; can redirect in-cluster traffic past the host firewall's FORWARD reject.
        ;; Populate it FIRST and independently: resolving an unsupported
        ;; NetworkPolicy (below) can throw, and keeping that resolution out of this
        ;; let's bindings is what lets the delivery table still be written.
        (when native-p
          (converge-node-local-pod-delivery
           endpoints
           :directory-fn (lambda (sandbox)
                           (nth-value 2 (cni-pin-paths root sandbox)))))
        ;; Pod->host delivery table (podster-9b1): every local Pod gets the node's
        ;; host-local destinations (the API server 10.96.0.1, this node's own IP)
        ;; so the egress guard redirects that traffic to lo, past the host
        ;; firewall's INPUT reject. Independent and fail-soft, like the table above.
        ;; A gr8 sandbox's table holds the egress proxy alone (podster-1mzb), as does
        ;; that of a Pod in a gr8 run's namespace (podster-1prn).
        (when native-p
          (let ((pods (or (ignore-errors (gr8s.network::pod-ip-identity-map store))
                          (make-hash-table :test #'equal)))
                (namespace-labels (or (ignore-errors (gr8s.network::network-policy-namespace-labels store))
                                      (make-hash-table :test #'equal))))
            (converge-node-host-redirect
             (mapcar #'first endpoints)
             (ignore-errors (containerd-node-address (node-runtime-runtime node-runtime)))
             :directory-fn (lambda (sandbox)
                             (nth-value 2 (cni-pin-paths root sandbox)))
             :confined-p (lambda (sandbox)
                           (let* ((address (third (find sandbox endpoints :key #'first :test #'equal)))
                                  (pod (and address (gethash address pods))))
                             (and pod (or (gr8s.network::gr8-sandbox-pod-p pod)
                                          (gr8s.network::gr8-run-namespace-pod-p pod namespace-labels))))))))
        ;; NetworkPolicy, both directions (origin/main). Spec resolution can throw
        ;; on an unsupported policy, so it stays after the delivery tables above,
        ;; which must populate regardless.
        (let* ((specs (network-policy-specs-from-objects
                       (list-core-resources store "networkpolicies")))
               (cluster-policies (gr8s.network::cluster-network-policy-specs-from-objects
                                  (list-core-resources store "clusternetworkpolicies")))
               (profiles (gr8s.network::security-profile-specs-from-objects
                          (list-core-resources store "securityprofiles")))
               (ip-map (gr8s.network::pod-ip-identity-map store))
               (service-lb (node-runtime-service-lb node-runtime)))
          ;; Egress capture (podster-wv1w.2): send Pods whose policy names domains
          ;; through the node egress proxy, which decides by this view. Best-effort,
          ;; like the tables above.
          (setf (node-runtime-egress-view node-runtime)
                (list ip-map specs cluster-policies profiles (list-core-resources store "sandboxprofiles")
                      (gr8s.network::network-policy-namespace-labels store)))
          (when service-lb
            (gr8s.network::converge-egress-capture
             (gr8s.network::service-lb-dataplane-pin-directory service-lb) endpoints cluster-policies
             :pod-finder (lambda (address) (gethash address ip-map)) :profiles profiles))
          (funcall policy-converger
                   specs endpoints
                   :cluster-policies cluster-policies
                   :pod-finder (lambda (address) (gethash address ip-map))
                   :directory-fn (lambda (sandbox)
                                   (nth-value 2 (cni-pin-paths root sandbox)))))))))

(defvar *runtime-outage-snapshot-wait-seconds* 2
  "How long a snapshot waits for a restarting container runtime before giving up this attempt.")

(defun gateway-discovery-resources-p (resource)
  (member resource '("gatewayclasses" "gateways" "httproutes" "tcproutes" "tlsroutes" "grpcroutes")
          :test #'equal))

(defun unchanged-non-gateway-discovery-p (previous current)
  (and previous current
       (every (lambda (index)
                (loop for key being the hash-keys of index
                      always (or (gateway-discovery-resources-p (first key))
                                 (let ((old (gethash key previous)) (new (gethash key current)))
                                   (or (eq old new) (gr8s.store::json-value-equal-p old new))))))
              (list previous current))))

(defun gateway-node-cached-statuses (node-runtime assignments)
  "Return exact-version observations and whether every assigned Pod is covered."
  (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
    (let ((statuses nil))
      (dolist (assignment assignments (values (nreverse statuses) t))
        (let* ((uid (slot-value assignment 'gr8s.node.v1::uid))
               (version (slot-value assignment 'gr8s.node.v1::resource-version))
               (status (gethash uid (node-runtime-observed-statuses node-runtime))))
          (unless (and status
                       (equal version (gethash uid (node-runtime-assigned-versions node-runtime)))
                       (equal uid (slot-value status 'gr8s.node.v1::uid))
                       (equal version (slot-value status 'gr8s.node.v1::resource-version)))
            (return-from gateway-node-cached-statuses (values nil nil)))
          (push status statuses))))))

(defun node-gateway-update-p (node-runtime snapshot resources &optional (now (get-internal-real-time)))
  "Only skip unrelated work after success and with byte-identical node inputs.
Service grant and receiver envelope changes still run their original safety path."
  (let* ((previous (node-runtime-applied-snapshot node-runtime))
         (full-at (node-runtime-full-snapshot-applied-at node-runtime))
         (network (slot-value snapshot 'gr8s.node.v1::network))
         (assignments (slot-value snapshot 'gr8s.node.v1::pods)))
    (and previous full-at (<= 0 (- now full-at)) (< (- now full-at) internal-time-units-per-second)
         (or network (null (node-runtime-manager node-runtime)))
         (equalp (when network (ag-proto:serialize-to-bytes network))
                 (let ((old (slot-value previous 'gr8s.node.v1::network)))
                   (when old (ag-proto:serialize-to-bytes old))))
         (equalp (mapcar #'ag-proto:serialize-to-bytes (slot-value previous 'gr8s.node.v1::routes))
                 (mapcar #'ag-proto:serialize-to-bytes (slot-value snapshot 'gr8s.node.v1::routes)))
         (= (length assignments) (length (slot-value previous 'gr8s.node.v1::pods)))
         (every #'gr8s.apiserver::same-pod-assignment-p assignments (slot-value previous 'gr8s.node.v1::pods))
         (unchanged-non-gateway-discovery-p (node-runtime-discovery-resources node-runtime) resources)
         ;; An unchanged snapshot can be a request to refresh live Pod observations.
         ;; Only an actual Gateway configuration change authorizes cached observations.
         (not (gr8s.store::json-value-equal-p (node-runtime-discovery-resources node-runtime) resources))
         (nth-value 1 (gateway-node-cached-statuses node-runtime assignments)))))

(defun install-snapshot-registry-trust (resources)
  "Verify registries against the ClusterTrustBundles in a snapshot's decoded
RESOURCES. A failure keeps the trust already installed."
  (handler-case
      (gr8s.image-distribution::install-cluster-registry-trust
       (gr8s.image-distribution::cluster-registry-trust
        (loop for key being the hash-keys of resources using (hash-value object)
              when (equal "clustertrustbundles" (first key)) collect object)))
    (error (condition)
      (format *error-output* "gr8s: registry trust update failed: ~A~%" condition))))

(defun node-runtime-virtual-p (node-runtime)
  "Whether NODE-RUNTIME is a virtual node's, a browser node's: it runs in the process of
the node hosting it and shares that host's network, so the host's ports (node ports,
health checks, Gateway listeners) are that node's agent's to open, not this one's
(podster-mtqe)."
  (and (gethash (node-runtime-node-name node-runtime) *virtual-agents*) t))

(defvar *pod-pass-stall-report-seconds* 60
  "How long snapshot applications may keep being superseded before they reach every
assigned Pod, before the agent says so, and how often it says it again.")

(defun note-pod-pass-superseded (node-runtime pod reached total
                                 &optional (now (get-internal-real-time)))
  "Record that this application was superseded at POD, the REACHED-th of
TOTAL assigned Pods, and say so once applications have stopped short of the last
Pod for *POD-PASS-STALL-REPORT-SECONDS*. Each application starts again from the
first Pod, so while snapshots arrive faster than a pass takes, the Pods late in the
order are never reconciled: they get no renewed projected token, no updated
ConfigMap and no status, and nothing else reports it (podster-1n03)."
  (let ((since (node-runtime-pod-pass-superseded-since node-runtime))
        (reported (node-runtime-pod-pass-stall-reported-at node-runtime))
        (interval (* *pod-pass-stall-report-seconds* internal-time-units-per-second)))
    (cond ((null since) (setf (node-runtime-pod-pass-superseded-since node-runtime) now))
          ((and (>= (- now since) interval)
                (or (null reported) (>= (- now reported) interval)))
           (setf (node-runtime-pod-pass-stall-reported-at node-runtime) now)
           (format *error-output* "gr8s: for ~Ds every snapshot application was superseded ~
before it reached every Pod; the last stopped at Pod ~A/~A, ~D of ~D. Pods after it are not being updated.~%"
                   (round (- now since) internal-time-units-per-second)
                   (pod-namespace pod) (pod-name pod) reached total)
           t))))

(defun note-pod-pass-completed (node-runtime)
  "Record that a snapshot application reached every assigned Pod."
  (when (node-runtime-pod-pass-stall-reported-at node-runtime)
    (format *error-output* "gr8s: a snapshot application reached every Pod again.~%"))
  (setf (node-runtime-pod-pass-superseded-since node-runtime) nil
        (node-runtime-pod-pass-stall-reported-at node-runtime) nil))

(defun unchanged-pod-observation (node-runtime pod fingerprints now)
  "The observation last reported for POD when its reconciler would skip it by NOW -- running,
unchanged in FINGERPRINTS and at the same revision -- so a snapshot that only adds other Pods
does not re-converge every Pod already running; otherwise NIL."
  (and (gr8s.kubelet::unchanged-pod-status (node-runtime-reconciler node-runtime) pod fingerprints now)
       (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
         (gethash (pod-uid pod) (node-runtime-observed-statuses node-runtime)))))

(defvar *node-pod-workers* 8
  "How many assigned Pods a node converges at once. One Pod's sandbox creation waits on
containerd and CNI, so converging them one at a time leaves the node idle between them. On a
2-vCPU node a 49-Pod burst's p95 start latency was 11 s with 2, 8 s with 4 and 6-7 s with 8;
12 and 16 were no better.")

(defun map-assigned-pods-in-parallel (function pods &key (abandon (constantly nil)) (first-p (constantly nil)))
  "Call FUNCTION on each of PODS from up to *NODE-POD-WORKERS* threads and return its non-NIL
results in PODS' order. A condition that unwinds one call -- a superseded snapshot -- stops the
workers taking more Pods and is resignalled here, once they have all finished, so the caller's
handlers see it as they did a serial pass. Once every Pod has been taken, a true ABANDON stops
the wait for the ones still converging: they finish on their own threads, under their own Pod
locks, while this signals POD-RECONCILIATION-SUPERSEDED so a newer snapshot's Pods need not queue
behind the slowest of this one's (podster-1n03). Every Pod satisfying FIRST-P has finished
before any other starts: a deletion fences creation until its cleanup completes, so a serial
pass placed deletions first and a parallel one must too."
  (let ((first (remove-if-not first-p pods)))
    (when (and first (notevery first-p pods))
      (return-from map-assigned-pods-in-parallel
        (append (map-assigned-pods-in-parallel function first :abandon abandon)
                (map-assigned-pods-in-parallel function (remove-if first-p pods) :abandon abandon)))))
  (let* ((items (coerce pods 'vector))
         (results (make-array (length items) :initial-element nil))
         (next 0)
         (stop nil)
         (lock (bt:make-lock "gr8s node Pod workers")))
    (flet ((work ()
             (loop for index = (bt:with-lock-held (lock)
                                 (when (and (null stop) (< next (length items)))
                                   (prog1 next (incf next))))
                   while index
                   do (handler-case (setf (aref results index) (funcall function (aref items index)))
                        (serious-condition (condition)
                          (bt:with-lock-held (lock) (unless stop (setf stop condition)))))))
           (all-taken-p () (bt:with-lock-held (lock) (>= next (length items)))))
      (let ((threads (loop repeat (min *node-pod-workers* (length items))
                           collect (bt:make-thread #'work :name "gr8s node Pod worker"))))
        (loop while (some #'bt:thread-alive-p threads)
              do (when (and (all-taken-p) (funcall abandon))
                   (error 'pod-reconciliation-superseded))
                 (sleep 0.01))))
    (when stop (error stop))
    (remove nil (coerce results 'list))))

(defun reconcile-node-snapshot (node-runtime snapshot)
  "Apply one control-plane SNAPSHOT to this node and return the assigned Pods' observed
statuses. Errors unless the runtime is running, and waits briefly for a restarting
container runtime -- leaving the revision unacknowledged (NODE-SNAPSHOT-INCOMPLETE) rather
than act against a down runtime. Under the apply lock, and re-checking the snapshot is
still current at each step, it applies the assigned network, records the assigned
versions, withdraws Pods the server no longer assigns, installs the assigned resource
objects, converges the Service LB, node ports, health checks, NetworkPolicy and Gateway
listeners (all fail-soft), then creates or updates each assigned Pod and caches its
observation. Signals NODE-SNAPSHOT-INCOMPLETE when any Pod could not be applied or parsed,
or Gateway listeners did not converge, so the revision is retried."
  (unless (eq :running (node-runtime-state node-runtime))
    (error 'runtime-error :message "node runtime is not running"))
  ;; Don't start, stop or fail Pods against a runtime that is restarting. Wait a
  ;; little for it, then leave the revision unacknowledged so it is retried.
  (let ((runtime (node-runtime-runtime node-runtime)))
    (when (runtime-unavailable-message runtime)
      (let ((availability (and (containerd-runtime-p runtime) (containerd-runtime-availability runtime))))
        (unless (and availability
                     (wait-for-runtime-available availability *runtime-outage-snapshot-wait-seconds*)
                     (not (runtime-unavailable-message runtime)))
          (error 'node-snapshot-incomplete
                 :message (format nil "skipping Pod synchronization: ~A"
                                  (or (runtime-unavailable-message runtime) "container runtime is down")))))))
  (bt:with-lock-held ((node-runtime-apply-lock node-runtime))
    (ensure-node-snapshot-current node-runtime snapshot)
    (multiple-value-bind (public-resources next-cache)
        (handler-case
            (gr8s.kubelet::decode-service-discovery-projection
             (slot-value snapshot 'gr8s.node.v1::service-discovery-objects-json)
             (node-runtime-discovery-cache node-runtime))
          (error (condition)
            (setf (node-runtime-applied-snapshot node-runtime) nil)
            (error condition)))
      (install-snapshot-registry-trust public-resources)
      (let ((gateway-update (node-gateway-update-p node-runtime snapshot public-resources))
            (convergence-ready t)
            (gateway-failure nil))
        ;; A partial failed apply must never authorize skipping work on a retry.
        (setf (node-runtime-applied-snapshot node-runtime) nil)
        (setf (node-runtime-gateway-synchronized-p node-runtime) nil)
        (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
          (setf (node-runtime-service-risk-ready-revision node-runtime) nil
                (node-runtime-service-selection-ready-revision node-runtime) nil))
        (unless gateway-update (apply-node-runtime-network node-runtime snapshot))
        (publish-node-snapshot-service-receivers node-runtime snapshot)
        (ensure-node-snapshot-service-receivers-ready node-runtime snapshot)
        (let ((assignments (slot-value snapshot 'gr8s.node.v1::pods))
              (failed nil))
          (unless gateway-update
            (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
              (clrhash (node-runtime-assigned-versions node-runtime))
              (dolist (assignment assignments)
                (setf (gethash (slot-value assignment 'gr8s.node.v1::uid)
                               (node-runtime-assigned-versions node-runtime))
                      (slot-value assignment 'gr8s.node.v1::resource-version))))
            ;; KEP-3756: volumes of Pods this node no longer knows, as after a lost store or a
            ;; reboot that took their sandboxes, are found on disk and cleaned up. Like the
            ;; kubelet's housekeeping, at most every +ORPHANED-VOLUME-CLEANUP-SECONDS+: a burst
            ;; of Pod writes sends snapshots far faster, and each look walks every Pod's directory.
            (let ((runtime (node-runtime-runtime node-runtime)))
              (when (and (containerd-runtime-p runtime)
                         (>= (get-internal-real-time) (node-runtime-next-orphaned-volume-cleanup node-runtime)))
                (setf (node-runtime-next-orphaned-volume-cleanup node-runtime)
                      (+ (get-internal-real-time)
                         (* +orphaned-volume-cleanup-seconds+ internal-time-units-per-second)))
                (ignore-errors
                 (gr8s.kubelet::cleanup-orphaned-pod-volumes
                  runtime
                  (append (mapcar (lambda (assignment) (slot-value assignment 'gr8s.node.v1::uid)) assignments)
                          (mapcar #'pod-uid (list-pods (node-runtime-store node-runtime))))))))
            (remove-unassigned-pods
             node-runtime assignments
             :on-failure
             (lambda (pod condition)
               ;; Deletion intent is durable, so the reconciliation worker keeps retrying
               ;; this Pod. Only a lost intent has to hold back the acknowledgement.
               (unless (and (typep condition 'kubernetes-error)
                            (member (kubernetes-error-status-code condition) '(404 409)))
                 (format *error-output* "gr8s Pod ~A/~A removal failed: ~A~%"
                         (pod-namespace pod) (pod-name pod) condition))
               (unless (withdrawal-durable-p node-runtime pod)
                 (push pod failed)))))
          (install-assigned-resource-objects
           (node-runtime-store node-runtime) assignments
           (slot-value snapshot 'gr8s.node.v1::service-discovery-objects-json)
           :public-resources public-resources)
          ;; Converge the socket LB from the just-installed Service/EndpointSlice
          ;; discovery data. A transient map error must not abort Pod reconciliation;
          ;; the v2 snapshot acknowledgement is withheld below until risk readback.
          (when (node-runtime-service-lb-controller node-runtime)
            (handler-case
                (let* ((controller (node-runtime-service-lb-controller node-runtime))
                       (risk-map (service-lb-map (node-runtime-service-lb node-runtime)
                                                 "gr8s_nat_risk_v2"))
                       (grant-mode (node-snapshot-service-grant-mode node-runtime snapshot)))
                  (converge-node-runtime-service-lb
                   node-runtime :publish-services-p
                   (cond ((null risk-map) t)
                         ((and grant-mode
                               (node-runtime-service-selection-grant-digest node-runtime))
                          :retain)
                         (t nil)))
                  (when (gr8s.controllers:service-lb-risk-published-p controller)
                    (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
                      (when (= (node-runtime-received-revision node-runtime)
                               (slot-value snapshot 'gr8s.node.v1::revision))
                        (setf (node-runtime-service-risk-ready-revision node-runtime)
                              (slot-value snapshot 'gr8s.node.v1::revision)))))
                  (when (and (eq grant-mode :current)
                             (node-runtime-local-risk-ready-p node-runtime))
                    (converge-node-runtime-service-lb node-runtime :publish-services-p t)
                    (bt:with-lock-held ((node-runtime-arrival-lock node-runtime))
                      (when (= (node-runtime-received-revision node-runtime)
                               (slot-value snapshot 'gr8s.node.v1::revision))
                        (setf (node-runtime-service-selection-ready-revision node-runtime)
                              (slot-value snapshot 'gr8s.node.v1::revision)
                              (node-runtime-service-selection-grant-digest node-runtime)
                              (copy-seq (slot-value snapshot
                                                    'gr8s.node.v1::service-risk-grant-digest)))))))
              (error (condition)
                (setf convergence-ready nil)
                (format *error-output* "gr8s: Service LB convergence failed: ~A~%" condition))))
          (unless (or gateway-update (node-runtime-virtual-p node-runtime))
            (handler-case
                (progn
                  (converge-node-port-forwarders (node-runtime-node-port-forwarders node-runtime)
                                                 (node-runtime-store node-runtime)
                                                 :node-name (node-runtime-node-name node-runtime)
                                                 :node-address
                                                 (ignore-errors (containerd-node-address
                                                                 (node-runtime-runtime node-runtime))))
                  (converge-health-check-servers (node-runtime-health-check-servers node-runtime)
                                                 (node-runtime-store node-runtime)
                                                 :node-name (node-runtime-node-name node-runtime))
                  ;; The proxy has synced: kube-proxy's health server says so from now on, and
                  ;; whether the control plane is taking this node out of service.
                  (setf gr8s.network::*node-proxy-eligible* (not (slot-value snapshot 'gr8s.node.v1::node-proxy-ineligible))
                        gr8s.network::*proxy-last-updated* (get-universal-time))
                  (unless (node-runtime-proxy-health-server node-runtime)
                    (setf (node-runtime-proxy-health-server node-runtime)
                          (or (gr8s.network::start-proxy-health-server) :off))))
              (error (condition)
                (setf convergence-ready nil)
                (format *error-output* "gr8s: node port convergence failed: ~A~%" condition)))
            ;; Attach per-Pod NetworkPolicy classifiers from the just-installed policy
            ;; objects. Fail-soft, like the Service LB above.
            (when (node-runtime-manager node-runtime)
              (handler-case
                  (converge-node-network-policies node-runtime)
                (error (condition)
                  (setf convergence-ready nil)
                  (format *error-output* "gr8s: NetworkPolicy convergence failed: ~A~%" condition)))))
          ;; Reconcile Gateway API L7 proxy listeners from the stored Gateway and
          ;; HTTPRoute objects. Created lazily; fail-soft like the convergences above.
          (handler-case
              (install-node-gateway-view node-runtime public-resources)
            (error (condition)
              (setf convergence-ready nil
                    gateway-failure (format nil "Gateway listener convergence incomplete: ~A" condition))
              (format *error-output* "gr8s: Gateway convergence failed: ~A~%" condition)))
          (when gateway-update
            (ensure-node-snapshot-current node-runtime snapshot)
            (ensure-node-snapshot-service-risk-ready node-runtime)
            (ensure-node-snapshot-service-receivers-ready node-runtime snapshot)
            (ensure-node-snapshot-service-selection-ready node-runtime snapshot)
            (multiple-value-bind (statuses complete) (gateway-node-cached-statuses node-runtime assignments)
              (unless complete
                (error 'node-snapshot-incomplete :message "Pod observations changed during Gateway update"))
              (setf (node-runtime-applied-snapshot node-runtime) (and convergence-ready snapshot)
                    (node-runtime-discovery-resources node-runtime) public-resources
                    (node-runtime-discovery-cache node-runtime) next-cache)
              (record-node-gateway-baseline node-runtime snapshot convergence-ready)
              (when gateway-failure (error 'node-snapshot-incomplete :message gateway-failure))
              (return-from reconcile-node-snapshot statuses)))
          (let* ((parsed (mapcar #'parse-node-assignment assignments))
                 (pods (stable-sort (remove nil parsed)
                                    (lambda (left right)
                                      (and (deletion-requested-p left)
                                           (not (deletion-requested-p right))))))
                 (reached 0)
                 (failed-lock (bt:make-lock "gr8s failed Pod assignments"))
                 (reconciler (node-runtime-reconciler node-runtime))
                 ;; One listing tells which Pods have nothing to converge, as for the worker's passes.
                 (fingerprints (gr8s.runtime:runtime-pod-fingerprints (node-runtime-runtime node-runtime)))
                 (listed-at (get-internal-real-time))
                 (statuses
                  (handler-bind
                      ((pod-reconciliation-superseded
                         (lambda (condition)
                           (declare (ignore condition))
                           (ignore-errors
                             (note-pod-pass-superseded node-runtime (nth (max 0 (1- reached)) pods)
                                                       reached (length pods))))))
                    (map-assigned-pods-in-parallel
                     (lambda (pod)
                       (handler-case
                                           (progn
                                             (incf reached)
                                             (ensure-node-snapshot-assigns-pod node-runtime snapshot pod)
                                             (or (unchanged-pod-observation node-runtime pod fingerprints listed-at)
                                                 (progn
                                                   (put-assigned-pod (node-runtime-store node-runtime) pod)
                                                   (ensure-node-snapshot-assigns-pod node-runtime snapshot pod)
                                                   (let* ((started (get-internal-real-time))
                                                          (status (reconcile-pod reconciler (pod-namespace pod) (pod-name pod))))
                                                     ;; As the kubelet's pod workers and start latency measure them.
                                                     (ignore-errors
                                                       (note-pod-sync (pod-uid pod) (pod-resource-version pod) (deletion-requested-p pod)
                                                                      (/ (- (get-internal-real-time) started) internal-time-units-per-second))
                                                       (note-pod-phase (pod-uid pod) (gethash "phase" status)))
                                                     (gr8s.kubelet::record-pod-sync reconciler pod fingerprints status listed-at)
                                                     (cache-node-observation node-runtime pod status)))))
                                         ;; The next Pod still has to run. Cancellation and
                                         ;; supersession aren't errors, so they still unwind this.
                                         (error (condition)
                                           (format *error-output* "gr8s Pod ~A/~A assignment failed: ~A~%"
                                                   (pod-namespace pod) (pod-name pod) condition)
                                           (bt:with-lock-held (failed-lock) (push pod failed))
                                           nil)))
                     pods
                     :abandon (lambda () (node-snapshot-superseded-p node-runtime snapshot))
                     :first-p #'deletion-requested-p))))
            (note-pod-pass-completed node-runtime)
            (ensure-node-snapshot-current node-runtime snapshot)
            (bt:with-lock-held ((node-runtime-observed-lock node-runtime))
              (forget-unassigned-pod-records (node-runtime-assigned-versions node-runtime)))
            (when (or failed (member nil parsed))
              (error 'node-snapshot-incomplete
                     :message (format nil "~D Pod assignment~:P not applied"
                                      (+ (length failed) (count nil parsed)))))
            (ensure-node-snapshot-service-risk-ready node-runtime)
            (ensure-node-snapshot-service-receivers-ready node-runtime snapshot)
            (ensure-node-snapshot-service-selection-ready node-runtime snapshot)
            (setf (node-runtime-applied-snapshot node-runtime) (and convergence-ready snapshot)
                  (node-runtime-full-snapshot-applied-at node-runtime) (and convergence-ready (get-internal-real-time))
                  (node-runtime-discovery-resources node-runtime) public-resources
                  (node-runtime-discovery-cache node-runtime) next-cache)
            (record-node-gateway-baseline node-runtime snapshot convergence-ready)
            ;; Finish Pod work, but retain a retry: unchanged desired state may never be sent again.
            (when gateway-failure (error 'node-snapshot-incomplete :message gateway-failure))
            statuses))))))

(defun node-operation-response (request status &key (exit-code 0) (message ""))
  "Build an OPERATION-RESPONSE for REQUEST carrying STATUS, exit code and message."
  (make-instance
   'gr8s.node.v1::operation-response
   :operation-id (slot-value request 'gr8s.node.v1::operation-id)
   :status status
   :exit-code exit-code
   :error-message message))

(defun node-operation-stream (request channel data &key (sequence 1) (eof t))
  "Build an OPERATION-STREAM frame for REQUEST carrying DATA on CHANNEL, with the given
sequence number and EOF flag."
  (make-instance
   'gr8s.node.v1::operation-stream
   :operation-id (slot-value request 'gr8s.node.v1::operation-id)
   :sequence sequence
   :channel channel
   :data data
   :eof eof))

(defun assigned-operation-pod (node-runtime request)
  "Return the Pod that REQUEST targets, erroring (\"not assigned to this agent\") when the
stored Pod's UID does not match the request's."
  (let* ((namespace (slot-value request 'gr8s.node.v1::namespace))
         (name (slot-value request 'gr8s.node.v1::pod))
         (uid (slot-value request 'gr8s.node.v1::pod-uid))
         (pod (get-pod (node-runtime-store node-runtime) namespace name)))
    (unless (string= uid (pod-uid pod))
      (error 'runtime-error
             :message (format nil "Pod ~A/~A is not assigned to this agent"
                              namespace name)))
    pod))

(defun wireguard-network-explanation (node-runtime destination-peer-id)
  "Explain DESTINATION-PEER-ID through its effective direct or sparse peer."
  (let* ((network (node-runtime-network node-runtime))
         (route
           (and network
                (find destination-peer-id (gethash "routes" network #())
                      :test #'string=
                      :key (lambda (candidate)
                             (gethash "nodeID" candidate)))))
         (hop (and route (gethash "nextHop" route)))
         (effective-peer-id
           (if hop (required-cni-string hop "nodeID") destination-peer-id))
         (object
           (wireguard-path-explanation-object
            (node-runtime-wireguard-path-state node-runtime) effective-peer-id)))
    (setf (gethash "destinationPeerID" object) destination-peer-id
          (gethash "nextHopPeerID" object) effective-peer-id
          (gethash "topologyReason" object)
          (if hop "sparse-next-hop" "direct-peer"))
    (when route
      (setf (gethash "destinationPodCIDR" object) (gethash "podCIDR" route)))
    object))

(defun handle-node-operation (node-runtime request)
  "Carry out a synchronous node operation for REQUEST -- container logs, or a one-shot
exec -- and return the list of (tag . message) replies to emit (a stdout/stderr stream
plus a completion response). Verifies the Pod is assigned first; any error, including an
unsupported kind, becomes a single failed response."
  (handler-case
      (let ((kind (slot-value request 'gr8s.node.v1::kind)))
        (unless (= kind gr8s.node.v1::+operationkind-operation_kind_network_explain+)
          (assigned-operation-pod node-runtime request))
        (case kind
          (#.gr8s.node.v1::+operationkind-operation_kind_network_explain+
           (let ((json
                   (com.inuoe.jzon:stringify
                    (wireguard-network-explanation
                     node-runtime
                     (slot-value request 'gr8s.node.v1::peer-id)))))
             (list
              (cons :operation-stream
                    (node-operation-stream
                     request gr8s.node.v1::+streamchannel-stream_channel_stdout+
                     (trivial-utf-8:string-to-utf-8-bytes json)))
              (cons :operation-response
                    (node-operation-response
                     request gr8s.node.v1::+operationstatus-operation_status_complete+)))))
          (#.gr8s.node.v1::+operationkind-operation_kind_logs+
           (let ((logs
                   (runtime-logs
                    (node-runtime-runtime node-runtime)
                    (slot-value request 'gr8s.node.v1::pod-uid)
                    (slot-value request 'gr8s.node.v1::container)
                    :previous (slot-value request 'gr8s.node.v1::previous))))
             (list
              (cons
               :operation-stream
               (node-operation-stream
                request
                gr8s.node.v1::+streamchannel-stream_channel_stdout+
                (trivial-utf-8:string-to-utf-8-bytes logs)))
              (cons
               :operation-response
               (node-operation-response
                request
                gr8s.node.v1::+operationstatus-operation_status_complete+)))))
          (#.gr8s.node.v1::+operationkind-operation_kind_exec+
           (let* ((result
                    (runtime-exec-sync
                     (node-runtime-runtime node-runtime)
                     (slot-value request 'gr8s.node.v1::pod-uid)
                     (slot-value request 'gr8s.node.v1::container)
                     (slot-value request 'gr8s.node.v1::command)))
                  (messages nil)
                  (sequence 0))
             (flet ((emit (enabled channel data)
                      (when (and enabled (plusp (length data)))
                        (push
                         (cons :operation-stream
                               (node-operation-stream
                                request channel data
                                :sequence (incf sequence)))
                         messages))))
               (emit (slot-value request 'gr8s.node.v1::stdout)
                     gr8s.node.v1::+streamchannel-stream_channel_stdout+
                     (runtime-exec-result-stdout result))
               (emit (slot-value request 'gr8s.node.v1::stderr)
                     gr8s.node.v1::+streamchannel-stream_channel_stderr+
                     (runtime-exec-result-stderr result)))
             (nreverse
              (push
               (cons
                :operation-response
                (node-operation-response
                 request
                 gr8s.node.v1::+operationstatus-operation_status_complete+
                 :exit-code (runtime-exec-result-exit-code result)))
               messages))))
          (otherwise
           (error 'runtime-error :message "Unsupported node operation"))))
    (error (condition)
      (list
       (cons
        :operation-response
        (node-operation-response
         request gr8s.node.v1::+operationstatus-operation_status_failed+
         :exit-code 1 :message (princ-to-string condition)))))))

(defstruct (node-exec-operation
             (:constructor make-node-exec-operation
                 (node-runtime request socket session emit)))
  node-runtime
  request
  socket
  ;; The SPDY connection to the runtime's streaming server.
  session
  emit
  thread
  ;; An alist of channel keyword to the stream carrying it.
  streams
  ;; What the error stream has said so far, read as one status at its end.
  (status-octets (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (sequence 0)
  (last-input-sequence 0)
  (exit-code 0)
  (finished-p nil)
  (trace-p nil)
  (cancel-requested-p nil)
  cancellation-error
  (output-bytes 0)
  (max-output-bytes most-positive-fixnum)
  ;; Output sent to a control plane that acknowledges it, and not yet acknowledged.
  (unacknowledged-output 0)
  (lock (bt:make-lock "gr8s interactive exec operation"))
  (output-window (bt:make-condition-variable :name "gr8s exec output window")))

(defgeneric cleanup-node-operation (operation)
  (:documentation "Release operation-kind-specific resources after its socket closes."))

(defmethod cleanup-node-operation ((operation node-exec-operation))
  (values))

(defun find-node-exec-operation (node-runtime operation-id)
  "Return the live node operation registered under OPERATION-ID, or NIL. Holds the
operations lock."
  (bt:with-lock-held ((node-runtime-operations-lock node-runtime))
    (gethash operation-id (node-runtime-operations node-runtime))))

(defun remember-node-exec-operation (node-runtime operation)
  "Register OPERATION under its operation id, erroring when one by that id already exists.
Holds the operations lock."
  (let ((operation-id
          (slot-value (node-exec-operation-request operation)
                      'gr8s.node.v1::operation-id)))
    (bt:with-lock-held ((node-runtime-operations-lock node-runtime))
      (when (gethash operation-id (node-runtime-operations node-runtime))
        (error 'runtime-error :message "Node operation already exists"))
      (setf (gethash operation-id (node-runtime-operations node-runtime))
            operation))))

(defun forget-node-exec-operation (operation)
  "Remove OPERATION from the operations table, but only while it is still the entry
registered under its id. Holds the operations lock."
  (let* ((node-runtime (node-exec-operation-node-runtime operation))
         (operation-id
           (slot-value (node-exec-operation-request operation)
                       'gr8s.node.v1::operation-id)))
    (bt:with-lock-held ((node-runtime-operations-lock node-runtime))
      (when (eq operation
                (gethash operation-id (node-runtime-operations node-runtime)))
        (remhash operation-id (node-runtime-operations node-runtime))))))

(defun emit-node-exec-response (operation status &key (exit-code 0) message)
  "Emit a terminal OPERATION-RESPONSE for OPERATION with STATUS, exit code and optional
message, through the operation's emit function."
  (funcall
   (node-exec-operation-emit operation) :operation-response
   (node-operation-response
    (node-exec-operation-request operation) status
    :exit-code exit-code :message (or message ""))))

(defun finish-node-exec-operation (operation &key error (emit-p t))
  "Finish OPERATION exactly once: mark it finished, shut down and close its socket, emit
(unless EMIT-P is NIL) a completed response with its exit code or a failed response carrying
ERROR, and only then deregister it. Idempotent; a second call does nothing."
  (let ((finish-p nil)
        (exit-code 0))
    (bt:with-lock-held ((node-exec-operation-lock operation))
      (unless (node-exec-operation-finished-p operation)
        (setf (node-exec-operation-finished-p operation) t
              finish-p t
              exit-code (node-exec-operation-exit-code operation))))
    (when finish-p
      ;; Deregistered only once its answer has gone: input arriving meanwhile, such as the
      ;; client's stdin EOF, finds a finished operation and is dropped. Not found, it was
      ;; answered with a failure that could reach the control plane first (podster-0zdd).
      (unwind-protect
           (progn
             (ignore-errors
               (usocket:socket-shutdown (node-exec-operation-socket operation) :io))
             (ignore-errors
               (usocket:socket-close (node-exec-operation-socket operation)))
             (cleanup-node-operation operation)
             (when emit-p
               (if error
                   (emit-node-exec-response
                    operation gr8s.node.v1::+operationstatus-operation_status_failed+
                    :exit-code 1 :message error)
                   (emit-node-exec-response
                    operation gr8s.node.v1::+operationstatus-operation_status_complete+
                    :exit-code exit-code))))
        (forget-node-exec-operation operation)))))

(defun node-exec-status-exit-code (data)
  "Parse the runtime's SPDY error-stream status DATA: (values exit-code failure). The exit
code is 0 on \"Success\", else the ExitCode cause. A failure with no exit code -- the
command never started, say its executable is missing -- returns the status's message as
FAILURE, to report as the runtime does, not as a bare exit code (podster-dcz). Unreadable
DATA is exit code 1."
  (handler-case
      (let* ((status
               (com.inuoe.jzon:parse data))
             (details (gethash "details" status))
             (causes (and details (gethash "causes" details))))
        (if (equal "Success" (gethash "status" status))
            0
            (let ((code (loop for cause across (or causes #())
                              when (string= "ExitCode" (gethash "reason" cause ""))
                                return (parse-integer (gethash "message" cause "")
                                                      :junk-allowed t))))
              (if code
                  code
                  (let ((message (gethash "message" status)))
                    (values 1 (if (and (stringp message) (plusp (length message)))
                                  message
                                  "the command failed to start")))))))
    (error () 1)))

(defun wait-for-node-exec-output-window (operation size)
  "Return once SIZE more output bytes may go to the control plane, or NIL if the operation has
finished. Only a control plane that acknowledges output asks for this: then a slow client holds
up this exec's reads from the runtime, as a kubelet's streams do, instead of its output piling up."
  (if (not (slot-value (node-exec-operation-request operation) 'gr8s.node.v1::acknowledges-output))
      t
      (bt:with-lock-held ((node-exec-operation-lock operation))
        (loop
          (when (node-exec-operation-finished-p operation) (return nil))
          (when (< (node-exec-operation-unacknowledged-output operation) +exec-output-window-bytes+)
            (incf (node-exec-operation-unacknowledged-output operation) size)
            (return t))
          ;; FINISH-NODE-EXEC-OPERATION doesn't signal this variable, so look again regularly.
          (bt:condition-wait (node-exec-operation-output-window operation)
                             (node-exec-operation-lock operation) :timeout 0.2)))))

(defun emit-node-exec-stream (operation channel data)
  "Emit one OPERATION-STREAM frame of DATA on CHANNEL for OPERATION, assigning the next
sequence number under the operation lock."
  (let ((sequence nil))
    (bt:with-lock-held ((node-exec-operation-lock operation))
      (setf sequence (incf (node-exec-operation-sequence operation))))
    (funcall
     (node-exec-operation-emit operation) :operation-stream
     (node-operation-stream
      (node-exec-operation-request operation) channel data
      :sequence sequence))))

(defun open-node-exec-streams (operation)
  "Open the streams the runtime expects for OPERATION's channels, in the order clients use."
  (let* ((request (node-exec-operation-request operation))
         (session (node-exec-operation-session operation))
         (streams (list (cons :error (spdy-open-stream session "error")))))
    (flet ((open-channel (slot channel name)
             (when (slot-value request slot)
               (push (cons channel (spdy-open-stream session name)) streams))))
      (open-channel 'gr8s.node.v1::stdin :stdin "stdin")
      (open-channel 'gr8s.node.v1::stdout :stdout "stdout")
      (open-channel 'gr8s.node.v1::stderr :stderr "stderr")
      (open-channel 'gr8s.node.v1::tty :resize "resize"))
    (setf (node-exec-operation-streams operation) streams)))

(defun run-node-exec-reader (operation)
  "Forward output until the error stream and every output stream have ended."
  (let ((streams (node-exec-operation-streams operation))
        (open (remove-if (lambda (entry) (member (car entry) '(:stdin :resize))) (node-exec-operation-streams operation)))
        (status (node-exec-operation-status-octets operation)))
    (flet ((channel-of (id) (car (rassoc id streams))))
      (handler-case
          (loop while open
                do (let ((frame (spdy-read-frame (node-exec-operation-session operation))))
                     (ecase (first frame)
                       ((nil) (return))
                       (:reset (setf open (remove (second frame) open :key #'cdr)))
                       (:data
                        (destructuring-bind (id fin data) (rest frame)
                          (case (channel-of id)
                            (:stdout (when (and (plusp (length data))
                                                (wait-for-node-exec-output-window operation (length data)))
                                       (emit-node-exec-stream
                                        operation gr8s.node.v1::+streamchannel-stream_channel_stdout+ data)))
                            (:stderr (when (and (plusp (length data))
                                                (wait-for-node-exec-output-window operation (length data)))
                                       (emit-node-exec-stream
                                        operation gr8s.node.v1::+streamchannel-stream_channel_stderr+ data)))
                            (:error (loop for octet across data do (vector-push-extend octet status))))
                          (when fin (setf open (remove id open :key #'cdr))))))))
        (error (condition)
          (unless (node-exec-operation-finished-p operation)
            (finish-node-exec-operation operation :error (princ-to-string condition)))
          (return-from run-node-exec-reader nil)))))
  ;; remotecommand v4 reports every end on the error stream, success included, so streams
  ;; that ended without a status leave the exit status unknown, never 0 (podster-devy). When
  ;; this side closed them, the operation is already finished and this does nothing.
  (let ((status (node-exec-operation-status-octets operation)))
    (if (zerop (length status))
        (finish-node-exec-operation
         operation :error "the container runtime ended the stream without the command's exit status")
        (multiple-value-bind (code failure)
            (node-exec-status-exit-code (coerce status '(simple-array (unsigned-byte 8) (*))))
          (bt:with-lock-held ((node-exec-operation-lock operation))
            (setf (node-exec-operation-exit-code operation) code))
          (finish-node-exec-operation operation :error failure)))))

(defun start-node-exec-operation (node-runtime request emit)
  "Start a streamed exec or attach for REQUEST: open the connection to the runtime's
streaming server and its per-channel streams, register the operation, emit an \"accepted\"
response, and spawn a reader thread that forwards output until the streams end. Returns
the operation. Verifies the Pod is assigned first, and closes the socket and errors if
stream setup fails."
  (assigned-operation-pod node-runtime request)
  (let* ((runtime (node-runtime-runtime node-runtime))
         (uid (slot-value request 'gr8s.node.v1::pod-uid))
         (container (slot-value request 'gr8s.node.v1::container))
         (channels (list :stdin (slot-value request 'gr8s.node.v1::stdin)
                         :stdout (slot-value request 'gr8s.node.v1::stdout)
                         :stderr (slot-value request 'gr8s.node.v1::stderr)
                         :tty (slot-value request 'gr8s.node.v1::tty)))
         (url (if (= (slot-value request 'gr8s.node.v1::kind)
                     gr8s.node.v1::+operationkind-operation_kind_attach+)
                  (apply #'runtime-attach-url runtime uid container channels)
                  (apply #'runtime-exec-url runtime uid container
                         (slot-value request 'gr8s.node.v1::command) channels))))
    (multiple-value-bind (socket session) (connect-runtime-stream url)
      (let ((operation
              (make-node-exec-operation
               node-runtime request socket session emit)))
        (handler-case (open-node-exec-streams operation)
          (error (condition)
            (ignore-errors (usocket:socket-close socket))
            (error 'runtime-error :message (princ-to-string condition))))
        (remember-node-exec-operation node-runtime operation)
        (emit-node-exec-response
         operation gr8s.node.v1::+operationstatus-operation_status_accepted+)
        (setf (node-exec-operation-thread operation)
              (bt:make-thread
               (lambda () (run-node-exec-reader operation))
               :name "gr8s interactive exec reader"))
        operation))))

(defun node-terminal-size-octets (input)
  "Return the JSON the runtime's resize stream reads for a terminal-resize INPUT."
  (trivial-utf-8:string-to-utf-8-bytes
   (format nil "{\"Width\":~D,\"Height\":~D}~%"
           (slot-value input 'gr8s.node.v1::columns)
           (slot-value input 'gr8s.node.v1::rows))))

(defun write-node-exec-input (operation input)
  "Forward one interactive INPUT for OPERATION to the runtime -- stdin data/EOF, or a
terminal resize. Ignores a replay of the last input, and signals on an older input
sequence or an unsupported channel. Holds the operation lock while advancing the
last-input sequence."
  ;; The generated binding renames this field's slot because SEQUENCE is a
  ;; Common Lisp symbol, while preserving the protobuf :SEQUENCE initarg.
  (let ((sequence
          (slot-value input 'gr8s.node.v1::proto-sequence))
        (session (node-exec-operation-session operation))
        (streams (node-exec-operation-streams operation)))
    (bt:with-lock-held ((node-exec-operation-lock operation))
      (let ((last-sequence (node-exec-operation-last-input-sequence operation)))
        (when (< sequence last-sequence)
          (error 'runtime-error :message "Interactive input sequence is stale"))
        ;; The control plane retries once when a relay reply is lost. The first send
        ;; may already have applied both the data and its output acknowledgement.
        (when (= sequence last-sequence)
          (return-from write-node-exec-input operation)))
      (setf (node-exec-operation-last-input-sequence operation) sequence)
      (let ((acknowledged (slot-value input 'gr8s.node.v1::acknowledged-bytes)))
        (when (plusp acknowledged)
          (setf (node-exec-operation-unacknowledged-output operation)
                (max 0 (- (node-exec-operation-unacknowledged-output operation) acknowledged)))
          (bt:condition-notify (node-exec-operation-output-window operation)))))
    (case (slot-value input 'gr8s.node.v1::channel)
      (#.gr8s.node.v1::+streamchannel-stream_channel_stdin+
       (let ((stdin (cdr (assoc :stdin streams))) (data (slot-value input 'gr8s.node.v1::data))
             (eof (slot-value input 'gr8s.node.v1::eof)))
         (when (and stdin (or eof (plusp (length data))))
           (spdy-write-data session stdin data :fin eof))))
      (#.gr8s.node.v1::+streamchannel-stream_channel_terminal_resize+
       (let ((resize (cdr (assoc :resize streams))))
         (when resize (spdy-write-data session resize (node-terminal-size-octets input)))))
      (otherwise
       (error 'runtime-error :message "Unsupported interactive input channel")))))

(defparameter *reclaim-volume-call* #'reclaim-provisioned-volume
  "Remove a provisioned volume's directory, taking the state directory and the PV.")

(defun start-volume-reclaim-operation (node-runtime request emit)
  "Queue a volume's removal. A request for one already running joins it, so a control plane
that reconnects or restarts gets the answer without a second deletion racing the first."
  (let ((volume (com.inuoe.jzon:parse (slot-value request 'gr8s.node.v1::volume-json)))
        (directory (node-runtime-state-directory node-runtime))
        (reclaim *reclaim-volume-call*))
    (work-queue-submit
     (node-runtime-reclaim-queue node-runtime)
     (storage-resource-name volume)
     (volume-reclaim-lane volume)
     (lambda () (funcall reclaim directory volume))
     :on-done
     (lambda (value condition)
       (declare (ignore value))
       (funcall
        emit :operation-response
        (if condition
            (node-operation-response request gr8s.node.v1::+operationstatus-operation_status_failed+
                                     :exit-code 1 :message (princ-to-string condition))
            (node-operation-response request gr8s.node.v1::+operationstatus-operation_status_complete+)))))))

(defun start-metrics-operation (node-runtime request emit)
  "Report this node's container usage on its own thread, since it waits on the container runtime."
  (bt:make-thread
   (lambda ()
     (handler-case
         (let ((metrics
                 (kubelet-stats-summary-object
                  (collect-kubelet-node-stats
                   (node-runtime-runtime node-runtime)
                   (node-runtime-node-name node-runtime)))))
           (funcall emit :operation-stream
                    (node-operation-stream
                     request gr8s.node.v1::+streamchannel-stream_channel_stdout+
                     (gr8s.resources:stringify-to-utf-8-bytes metrics)))
           (funcall emit :operation-response
                    (node-operation-response request gr8s.node.v1::+operationstatus-operation_status_complete+)))
       (error (condition)
         (funcall emit :operation-response
                  (node-operation-response request gr8s.node.v1::+operationstatus-operation_status_failed+
                                           :exit-code 1 :message (princ-to-string condition))))))
   :name "gr8s container metrics"))

(defun node-log-selection (request)
  "The keyword arguments of RUNTIME-SEND-LOGS that REQUEST, a LOGS operation, selects."
  (let ((since (slot-value request 'gr8s.node.v1::log-since-unix-seconds)))
    (list :previous (slot-value request 'gr8s.node.v1::previous)
          :tail-lines (and (slot-value request 'gr8s.node.v1::log-tail)
                           (slot-value request 'gr8s.node.v1::log-tail-lines))
          :since (and (plusp since) (+ since (encode-universal-time 0 0 0 1 1 1970 0)))
          :start-offset (slot-value request 'gr8s.node.v1::log-start-offset))))

(defun run-node-logs-operation (operation uid container selection)
  "Send CONTAINER's log as SELECTION asks, a piece at a time, each saying where in the
file it begins. A slow client holds the reading up: the file is never read whole."
  (handler-case
      (let ((request (node-exec-operation-request operation)))
        (apply #'runtime-send-logs
               (node-runtime-runtime (node-exec-operation-node-runtime operation)) uid container
               (lambda (piece offset)
                 (unless (wait-for-node-exec-output-window operation (length piece))
                   (return-from run-node-logs-operation))
                 (let ((stream (node-operation-stream
                                request gr8s.node.v1::+streamchannel-stream_channel_stdout+ piece
                                :sequence (bt:with-lock-held ((node-exec-operation-lock operation))
                                            (incf (node-exec-operation-sequence operation)))
                                :eof nil)))
                   (setf (slot-value stream 'gr8s.node.v1::log-positioned) t
                         (slot-value stream 'gr8s.node.v1::log-offset) offset)
                   (funcall (node-exec-operation-emit operation) :operation-stream stream)))
               selection)
        (finish-node-exec-operation operation))
    (error (condition)
      (finish-node-exec-operation operation :error (princ-to-string condition)))))

(defun start-node-upgrade-operation (node-runtime request emit)
  "Upgrade this host as REQUEST, an UPGRADE operation, asks, reporting each step."
  (let ((operation (make-node-exec-operation node-runtime request nil nil emit)))
    (remember-node-exec-operation node-runtime operation)
    (emit-node-exec-response operation gr8s.node.v1::+operationstatus-operation_status_accepted+)
    (setf (node-exec-operation-thread operation)
          (bt:make-thread
           (lambda ()
             (handler-case
                 (progn
                   (gr8s.upgrade:run-host-upgrade (slot-value request 'gr8s.node.v1::upgrade-reference)
                                     (lambda (line)
                                       (emit-node-exec-stream operation gr8s.node.v1::+streamchannel-stream_channel_stdout+
                                                              (trivial-utf-8:string-to-utf-8-bytes
                                                               (format nil "~A~%" line)))))
                   (finish-node-exec-operation operation))
               (error (condition)
                 (finish-node-exec-operation operation :error (princ-to-string condition)))))
           :name "gr8s host upgrade"))
    operation))

(defun start-node-logs-operation (node-runtime request emit)
  "Stream the log REQUEST names, as RUN-NODE-LOGS-OPERATION does."
  (assigned-operation-pod node-runtime request)
  (let ((operation (make-node-exec-operation node-runtime request nil nil emit)))
    (remember-node-exec-operation node-runtime operation)
    (emit-node-exec-response operation gr8s.node.v1::+operationstatus-operation_status_accepted+)
    (setf (node-exec-operation-thread operation)
          (bt:make-thread
           (lambda ()
             (run-node-logs-operation operation
                                      (slot-value request 'gr8s.node.v1::pod-uid)
                                      (slot-value request 'gr8s.node.v1::container)
                                      (node-log-selection request)))
           :name "gr8s log stream"))
    operation))

(defun dispatch-node-operation (node-runtime variant payload emit)
  "Dispatch one operation-protocol envelope (VARIANT, PAYLOAD) to its handler, emitting
replies through EMIT. A new request starts the matching operation (metrics, volume
reclaim, port-forward, dial, streamed exec/attach, or a synchronous op); input and cancel are
routed to the live operation; a closed session abandons all operations. A request that
errors becomes a failed response; an error on any other variant is re-signaled."
  (handler-case
      (case variant
        (:operation-request
         (cond
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_metrics+)
            (start-metrics-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_reclaim_volume+)
            (start-volume-reclaim-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_port_forward+)
            (start-node-port-forward-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_dial+)
            (start-node-dial-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_flows+)
            (start-node-flows-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_logs+)
            (start-node-logs-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_upgrade+)
            (start-node-upgrade-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_slynk+)
            (start-node-slynk-operation node-runtime payload emit))
           ((= (slot-value payload 'gr8s.node.v1::kind)
               gr8s.node.v1::+operationkind-operation_kind_trace+)
            (start-node-trace-operation node-runtime payload emit))
           ;; Every exec streams through the runtime's streaming server, as kubelet's do: a
           ;; synchronous one would hold this session's reader until the command ended.
           ((member (slot-value payload 'gr8s.node.v1::kind)
                    (list gr8s.node.v1::+operationkind-operation_kind_attach+
                          gr8s.node.v1::+operationkind-operation_kind_exec+))
            (start-node-exec-operation node-runtime payload emit))
           (t
            (dolist (reply (handle-node-operation node-runtime payload))
              (funcall emit (car reply) (cdr reply))))))
        (:operation-input
         (let ((operation
                 (find-node-exec-operation
                  node-runtime
                  (slot-value payload 'gr8s.node.v1::operation-id))))
           ;; One operation's input, which can arrive after it ended, is only that
           ;; operation's problem: the session carries every other Pod's traffic.
           (cond
             ;; A forwarded connection can end while its last data is on the way.
             ((and (null operation) (plusp (slot-value payload 'gr8s.node.v1::acknowledged-bytes))))
             ((null operation)
              (funcall
               emit :operation-response
               (node-operation-response
                payload gr8s.node.v1::+operationstatus-operation_status_failed+
                :exit-code 1 :message "Interactive operation was not found")))
             ;; Its answer is on the way, and its streams are closed.
             ((node-exec-operation-finished-p operation))
             ((typep operation 'node-port-forward-operation)
              (handler-case (write-node-port-forward-input operation payload)
                (error (condition)
                  (finish-node-exec-operation operation :error (princ-to-string condition)))))
             ((typep operation 'node-slynk-operation)
              (handler-case (write-node-slynk-input operation payload)
                (error (condition)
                  (finish-node-exec-operation operation :error (princ-to-string condition)))))
             ((node-exec-operation-trace-p operation)
              (acknowledge-node-trace-output operation payload))
             (t
              (handler-case (write-node-exec-input operation payload)
                (error (condition)
                  (finish-node-exec-operation operation :error (princ-to-string condition))))))))
        (:operation-cancel
         (let ((operation
                 (find-node-exec-operation
                  node-runtime
                  (slot-value payload 'gr8s.node.v1::operation-id))))
           (when operation
             (let ((reason (or (slot-value payload 'gr8s.node.v1::reason)
                               "operation cancelled")))
               (if (node-exec-operation-trace-p operation)
                   (request-node-trace-stop operation reason)
                   (finish-node-exec-operation operation :error reason))))))
        (:session-closed
         (abandon-all-node-operations node-runtime))
        (otherwise
         (error 'runtime-error :message "Unsupported operation envelope")))
    (error (condition)
      (if (eq variant :operation-request)
          (funcall
           emit :operation-response
           (node-operation-response
            payload gr8s.node.v1::+operationstatus-operation_status_failed+
            :exit-code 1 :message (princ-to-string condition)))
          (error condition)))))

(defun cancel-all-node-operations (node-runtime reason)
  "Finish every live node operation as a failure with REASON, emitting each a failed
response."
  (let ((operations nil))
    (bt:with-lock-held ((node-runtime-operations-lock node-runtime))
      (maphash (lambda (id operation)
                 (declare (ignore id))
                 (push operation operations))
               (node-runtime-operations node-runtime)))
    (dolist (operation operations)
      (finish-node-exec-operation operation :error reason))))

(defun abandon-all-node-operations (node-runtime)
  "Finish every live node operation without emitting any response, for a session that has
already gone away."
  (let ((operations nil))
    (bt:with-lock-held ((node-runtime-operations-lock node-runtime))
      (maphash (lambda (id operation)
                 (declare (ignore id))
                 (push operation operations))
               (node-runtime-operations node-runtime)))
    (dolist (operation operations)
      (finish-node-exec-operation operation :emit-p nil))))
