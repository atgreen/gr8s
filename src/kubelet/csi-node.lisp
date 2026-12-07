;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Do a kubelet's half of CSI: find drivers through the plugin registry, then stage
;;;; and publish their volumes for a node's Pods, and undo that when each Pod ends.
;;;; Paths match the kubelet's, because driver manifests mount them by that name.

(in-package #:gr8s.kubelet)

(defparameter *csi-kubelet-root* "/var/lib/kubelet/"
  "Where drivers expect the kubelet's plugin registry, staging and Pod directories.")

(defparameter *csi-rpc-timeout-seconds* 120)

(defstruct csi-plugin
  name endpoint socket socket-inode node-id max-volumes topology stage-unstage-p
  ;; The driver applies a Pod's fsGroup itself, given volume_mount_group (VOLUME_MOUNT_GROUP).
  mount-group-p
  ;; The driver grows a volume's filesystem itself with NodeExpandVolume (EXPAND_VOLUME).
  expand-p
  ;; The driver tells one writer from several on a node (SINGLE_NODE_MULTI_WRITER, KEP-2485).
  multi-writer-p
  ;; When NodeGetInfo was last asked, in universal time (KEP-4876).
  (refreshed (get-universal-time)))

(define-condition csi-rpc-error (runtime-error)
  ((status :initarg :status :initform nil :reader csi-rpc-error-status))
  (:documentation "A CSI RPC that the driver answered with a gRPC status other than OK."))

(defvar *csi-plugins* (make-hash-table :test #'equal)
  "Registered drivers on this agent, by name.")
(defvar *csi-plugins-lock* (bt:make-lock "gr8s CSI plugins"))

(defstruct kubelet-plugin-handler register prune known-p)

(defvar *kubelet-plugin-handlers* (make-hash-table :test #'equal)
  "Node plugin registration handlers indexed by kubelet plugin type.")

(defun register-kubelet-plugin-handler (type register prune known-p)
  "Register TYPE's node-plugin callbacks for discovery, pruning and deduplication."
  (setf (gethash type *kubelet-plugin-handlers*)
        (make-kubelet-plugin-handler :register register :prune prune :known-p known-p)))

(defun %call-csi-endpoint (socket operation request)
  "Make one CSI or registration RPC on the Unix SOCKET, returning its response."
  (let ((channel (make-unix-grpc-channel socket :timeout *csi-rpc-timeout-seconds*)))
    (unwind-protect
         (multiple-value-bind (response status)
             (let ((timeout *csi-rpc-timeout-seconds*))
               (flet ((node (function)
                        (funcall function (gr8s.csi.v1::make-node-stub channel) request :timeout timeout))
                      (registration (function)
                        (funcall function (gr8s.pluginregistration.v1::make-registration-stub channel)
                                 request :timeout timeout)))
                 (ecase operation
                   (:get-info (registration #'gr8s.pluginregistration.v1::registration-get-info))
                   (:notify (registration #'gr8s.pluginregistration.v1::registration-notify-registration-status))
                   (:node-get-info (node #'gr8s.csi.v1::node-node-get-info))
                   (:node-capabilities (node #'gr8s.csi.v1::node-node-get-capabilities))
                   (:stage (node #'gr8s.csi.v1::node-node-stage-volume))
                   (:unstage (node #'gr8s.csi.v1::node-node-unstage-volume))
                   (:publish (node #'gr8s.csi.v1::node-node-publish-volume))
                   (:unpublish (node #'gr8s.csi.v1::node-node-unpublish-volume))
                   (:expand (node #'gr8s.csi.v1::node-node-expand-volume)))))
           (unless (= status ag-grpc:+grpc-status-ok+)
             (error 'csi-rpc-error :status status
                    :message (format nil "CSI ~(~A~) failed with gRPC status ~D (~A)"
                                     operation status (ag-grpc:grpc-status-name status))))
           response)
      (ag-grpc:channel-close channel))))

(defparameter *csi-call* #'%call-csi-endpoint
  "Make a CSI RPC, taking the socket, an operation keyword and the request.")

(defun csi-kubelet-path (control &rest arguments)
  "Build a path under the kubelet root (*csi-kubelet-root*) by formatting CONTROL with
ARGUMENTS and appending the result to it. Returns a string. The shared prefix is the
point: drivers mount these paths by the kubelet's own name, so they must match it."
  (concatenate 'string *csi-kubelet-root* (apply #'format nil control arguments)))

(defun csi-registry-sockets ()
  "Return (PATH . INODE) for each socket node-driver-registrar has placed in the registry."
  (let ((directory (csi-kubelet-path "plugins_registry")))
    (when (ignore-errors (sb-posix:stat directory))
      (let ((handle (sb-posix:opendir directory)))
        (unwind-protect
             (loop for entry = (sb-posix:readdir handle)
                   until (sb-alien:null-alien entry)
                   for name = (sb-posix:dirent-name entry)
                   for path = (format nil "~A/~A" directory name)
                   for stat = (ignore-errors (sb-posix:lstat path))
                   when (and stat (= sb-posix:s-ifsock (logand (sb-posix:stat-mode stat) sb-posix:s-ifmt)))
                     collect (cons path (sb-posix:stat-ino stat)))
          (sb-posix:closedir handle))))))

(defun csi-plugin-version-supported-p (versions)
  "True when VERSIONS advertises some CSI 1.x version, which is the only spec version
this node speaks. A plugin offering none is refused at registration."
  (some (lambda (version) (uiop:string-prefix-p "1." version)) versions))

(defun register-csi-plugin (socket inode &optional info)
  "Register the driver behind one registry SOCKET, telling it whether that worked."
  (let ((info (or info (funcall *csi-call* socket :get-info
                                (make-instance 'gr8s.pluginregistration.v1::info-request)))))
    (flet ((notify (registered &optional (message ""))
             (funcall *csi-call* socket :notify
                      (make-instance 'gr8s.pluginregistration.v1::registration-status
                                     :plugin-registered registered :error message))))
      (handler-case
          (let ((name (gr8s.pluginregistration.v1::name info))
                (endpoint (gr8s.pluginregistration.v1::endpoint info)))
            (unless (equal "CSIPlugin" (gr8s.pluginregistration.v1::proto-plugin-info-type info))
              (error 'runtime-error :message "Plugin type is not CSIPlugin"))
            (unless (csi-driver-name-valid-p name)
              (error 'runtime-error :message "Plugin has an invalid driver name"))
            (unless (csi-plugin-version-supported-p (gr8s.pluginregistration.v1::supported-versions info))
              (error 'runtime-error :message "Plugin supports no CSI 1.x version"))
            (unless (storage-absolute-path-p endpoint)
              (error 'runtime-error :message "Plugin endpoint must be an absolute path"))
            (let* ((node-info (funcall *csi-call* endpoint :node-get-info
                                       (make-instance 'gr8s.csi.v1::node-get-info-request)))
                   (capabilities (funcall *csi-call* endpoint :node-capabilities
                                          (make-instance 'gr8s.csi.v1::node-get-capabilities-request)))
                   (topology (gr8s.csi.v1::accessible-topology node-info))
                   (plugin (make-csi-plugin
                            :name name :endpoint endpoint :socket socket :socket-inode inode
                            :node-id (gr8s.csi.v1::node-id node-info)
                            :max-volumes (gr8s.csi.v1::max-volumes-per-node node-info)
                            :topology (and topology (gr8s.csi.v1::segments topology))
                            :stage-unstage-p
                            (some (lambda (capability)
                                    (let ((rpc (gr8s.csi.v1::rpc capability)))
                                      (and rpc (eql 1 (gr8s.csi.v1::proto-rpc-type rpc)))))
                                  (gr8s.csi.v1::capabilities capabilities))
                            :mount-group-p
                            (some (lambda (capability)
                                    (let ((rpc (gr8s.csi.v1::rpc capability)))
                                      (and rpc (eql 6 (gr8s.csi.v1::proto-rpc-type rpc)))))
                                  (gr8s.csi.v1::capabilities capabilities))
                            :expand-p
                            (some (lambda (capability)
                                    (let ((rpc (gr8s.csi.v1::rpc capability)))
                                      (and rpc (eql 3 (gr8s.csi.v1::proto-rpc-type rpc)))))
                                  (gr8s.csi.v1::capabilities capabilities))
                            :multi-writer-p
                            (some (lambda (capability)
                                    (let ((rpc (gr8s.csi.v1::rpc capability)))
                                      (and rpc (eql 5 (gr8s.csi.v1::proto-rpc-type rpc)))))
                                  (gr8s.csi.v1::capabilities capabilities)))))
              (bt:with-lock-held (*csi-plugins-lock*)
                (setf (gethash name *csi-plugins*) plugin))
              (notify t)
              plugin))
        (error (condition)
          (notify nil (princ-to-string condition))
          (error condition))))))

(defun prune-csi-plugins (sockets)
  "Forget CSI registrations whose registrar socket is absent from SOCKETS."
  (bt:with-lock-held (*csi-plugins-lock*)
    (loop for plugin being the hash-values of *csi-plugins* using (hash-key name)
          unless (assoc (csi-plugin-socket plugin) sockets :test #'equal)
            collect name into gone
          finally (dolist (entry gone) (remhash entry *csi-plugins*)))))

(defun csi-plugin-socket-known-p (socket inode)
  "Return whether SOCKET and INODE identify an unchanged CSI registration."
  (bt:with-lock-held (*csi-plugins-lock*)
    (loop for plugin being the hash-values of *csi-plugins*
          thereis (and (equal socket (csi-plugin-socket plugin))
                       (eql inode (csi-plugin-socket-inode plugin))))))

(register-kubelet-plugin-handler "CSIPlugin" #'register-csi-plugin
                                 #'prune-csi-plugins #'csi-plugin-socket-known-p)

(defun ensure-csi-kubelet-directories ()
  "Create the kubelet directories CSI driver manifests mount as hostPath type Directory:
a kubelet makes them at startup, mode 0750, so they must exist before a driver arrives."
  (dolist (name '("pods/" "plugins/" "plugins_registry/"))
    (let ((path (csi-kubelet-path name)))
      (unless (ignore-errors (sb-posix:stat path))
        (ensure-directories-exist path)
        (sb-posix:chmod path #o750)))))

(defun scan-csi-plugin-registry ()
  "Register new or restarted drivers and forget those whose registry socket has gone."
  (ensure-csi-kubelet-directories)
  (let ((sockets (csi-registry-sockets)))
    (loop for handler being the hash-values of *kubelet-plugin-handlers*
          do (funcall (kubelet-plugin-handler-prune handler) sockets))
    (loop for (socket . inode) in sockets
          unless (loop for handler being the hash-values of *kubelet-plugin-handlers*
                       thereis (funcall (kubelet-plugin-handler-known-p handler) socket inode))
            do (handler-case
                   (let* ((info (funcall *csi-call* socket :get-info
                                         (make-instance 'gr8s.pluginregistration.v1::info-request)))
                          (type (gr8s.pluginregistration.v1::proto-plugin-info-type info))
                          (handler (gethash type *kubelet-plugin-handlers*)))
                     (unless handler
                       (funcall *csi-call* socket :notify
                                (make-instance 'gr8s.pluginregistration.v1::registration-status
                                               :plugin-registered nil
                                               :error (format nil "Plugin type ~A is not supported" type)))
                       (error 'runtime-error :message (format nil "Plugin type ~A is not supported" type)))
                     (funcall (kubelet-plugin-handler-register handler) socket inode info))
                 (error (condition)
                   (format *error-output* "gr8s node plugin at ~A did not register: ~A~%"
                           socket condition))))))

(defun csi-driver-registrations ()
  "Describe registered drivers for the agent's report to the control plane."
  (bt:with-lock-held (*csi-plugins-lock*)
    (sort (loop for plugin being the hash-values of *csi-plugins*
                collect (make-instance 'gr8s.node.v1::csi-driver-registration
                                       :name (csi-plugin-name plugin)
                                       :node-id (csi-plugin-node-id plugin)
                                       :max-volumes (or (csi-plugin-max-volumes plugin) 0)
                                       :topology (csi-plugin-topology plugin)))
          #'string< :key (lambda (registration) (slot-value registration 'gr8s.node.v1::name)))))

(defun csi-driver-allocatable-update-period (store driver)
  "DRIVER's CSIDriver nodeAllocatableUpdatePeriodSeconds, or NIL when it asks for no refresh."
  (let* ((object (ignore-errors (get-core-resource store "csidrivers" nil driver)))
         (period (and object (gethash "nodeAllocatableUpdatePeriodSeconds" (gethash "spec" object (core-object))))))
    (and (integerp period) (plusp period) period)))

(defun refresh-csi-plugin-allocatable (store &key (now (get-universal-time)) driver)
  "Ask each registered driver whose CSIDriver sets nodeAllocatableUpdatePeriodSeconds for its
NodeGetInfo again once that period has passed, or DRIVER at once, and keep the volume count it
reports for the node's CSINode, as upstream's kubelet does (KEP-4876). A failure is logged and
the old count kept. Returns the names refreshed."
  (let ((refreshed '()))
    (dolist (plugin (bt:with-lock-held (*csi-plugins-lock*)
                      (loop for plugin being the hash-values of *csi-plugins* collect plugin)))
      (let ((period (csi-driver-allocatable-update-period store (csi-plugin-name plugin))))
        (when (and period (if driver
                              (equal driver (csi-plugin-name plugin))
                              (>= (- now (csi-plugin-refreshed plugin)) period)))
          (setf (csi-plugin-refreshed plugin) now)
          (handler-case
              (let ((info (funcall *csi-call* (csi-plugin-endpoint plugin) :node-get-info
                                   (make-instance 'gr8s.csi.v1::node-get-info-request))))
                (bt:with-lock-held (*csi-plugins-lock*)
                  (setf (csi-plugin-max-volumes plugin) (gr8s.csi.v1::max-volumes-per-node info)))
                (push (csi-plugin-name plugin) refreshed))
            (error (condition)
              (format *error-output* "gr8s: refreshing CSI driver ~A's allocatable count: ~A~%"
                      (csi-plugin-name plugin) condition))))))
    (nreverse refreshed)))

(defun csi-attachment-resource-exhausted-p (status)
  "Whether a VolumeAttachment STATUS says the attach failed with gRPC ResourceExhausted (8)."
  (let ((error (and (hash-table-p status) (gethash "attachError" status))))
    (and (hash-table-p error) (eql 8 (gethash "errorCode" error)))))

(defun csi-plugin-for (driver)
  "Return the registered CSI-PLUGIN named DRIVER, taking the plugins lock for the lookup.
Signals a RUNTIME-ERROR when no driver by that name is registered on this node."
  (or (bt:with-lock-held (*csi-plugins-lock*) (gethash driver *csi-plugins*))
      (error 'runtime-error :message (format nil "CSI driver ~A is not registered on this node" driver))))

(defun csi-volume-directory (uid name)
  "The per-Pod directory (a string under the kubelet root) that holds the CSI volume NAME
for the Pod with UID. This is the kubelet's own layout, so a driver's bind mounts land
where its manifest expects."
  (csi-kubelet-path "pods/~A/volumes/kubernetes.io~~csi/~A/" uid name))

(defun csi-staging-path (driver handle)
  "Return the one staging path all of a node's Pods share for a volume."
  (csi-kubelet-path "plugins/kubernetes.io/csi/~A/~A/globalmount" driver
                    (string-downcase
                     (octets-to-hex
                      (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes handle))))))

(defun csi-access-mode (modes &optional multi-writer)
  "Map Kubernetes access modes to the CSI mode that promises the most sharing asked for. For a
driver with SINGLE_NODE_MULTI_WRITER (MULTI-WRITER), as upstream's kubelet maps them,
ReadWriteOncePod is SINGLE_NODE_SINGLE_WRITER and ReadWriteOnce SINGLE_NODE_MULTI_WRITER; for
others both are SINGLE_NODE_WRITER (KEP-2485)."
  (flet ((has (mode) (find mode modes :test #'equal)))
    (cond ((has "ReadWriteMany") 5)
          ((has "ReadOnlyMany") 3)
          ((and multi-writer (has "ReadWriteOncePod")) 6)
          (multi-writer 7)
          (t 1))))

(defun csi-driver-multi-writer-p (driver)
  "Whether DRIVER's registered plugin has the SINGLE_NODE_MULTI_WRITER node capability."
  (let ((plugin (ignore-errors (csi-plugin-for driver))))
    (and plugin (csi-plugin-multi-writer-p plugin))))

(defun csi-volume-capability (fs-type mount-flags access-mode)
  "Build a CSI VOLUME-CAPABILITY for a mount-type volume with FS-TYPE, MOUNT-FLAGS and
ACCESS-MODE (a CSI access-mode integer). A NIL FS-TYPE or MOUNT-FLAGS becomes empty. The
result is always a mount capability, never block."
  (let ((capability
          (make-instance 'gr8s.csi.v1::volume-capability
                         :mount (make-instance 'gr8s.csi.v1::mount-volume
                                               :fs-type (or fs-type "")
                                               :mount-flags (coerce (or mount-flags #()) 'list))
                         :access-mode (make-instance 'gr8s.csi.v1::access-mode :mode access-mode))))
    (setf (gr8s.csi.v1::access-type-case capability) :mount)
    capability))

(defun csi-hash-alist (table)
  "Convert a JSON string map into the alist the generated CSI messages use."
  (when table (loop for key being the hash-keys of table using (hash-value value) collect (cons key value))))

(defun csi-secret-data (store reference namespace)
  "Decode a Secret named by a CSI secret reference, as drivers expect.
NAMESPACE, a Pod's for an inline volume, always wins over one the reference names: only
a PersistentVolume's reference, passed with NAMESPACE NIL, may name another (podster-g4nm.11)."
  (when reference
    (let* ((secret (handler-case
                       (get-core-resource store "secrets" (or namespace (gethash "namespace" reference)) (gethash "name" reference))
                     (kubernetes-error ()
                       (error 'runtime-error :message "A CSI volume's Secret is not available to this node"))))
           (data (gethash "data" secret)))
      (when data
        (loop for key being the hash-keys of data using (hash-value value)
              collect (cons key (trivial-utf-8:utf-8-bytes-to-string (core-base64-bytes value "CSI secret"))))))))

(defun csi-driver-tokens (store pod driver)
  "Return the csi.storage.k8s.io/serviceAccount.tokens JSON the control plane minted for POD's
use of DRIVER, or signal until it has arrived."
  (let* ((secret (handler-case (get-core-resource store "secrets" (pod-namespace pod) (gr8s.resources::projected-token-secret-name pod))
                   (kubernetes-error () nil)))
         (encoded (and secret (gethash (gr8s.resources::csi-token-data-key driver) (gethash "data" secret (core-object))))))
    (unless encoded
      (error 'runtime-error :message (format nil "The control plane has not delivered CSI driver ~A's tokens" driver)))
    (trivial-utf-8:utf-8-bytes-to-string (ag-grpc:base64-decode encoded))))

(defun csi-driver-request-fields (store pod driver-object ephemeral)
  "Return (values attributes secrets) a CSIDriver asks the kubelet to add to a publish, as
upstream's does: Pod details only with podInfoOnMount (KEP-596 and the CSIDriver contract),
and with tokenRequests a token per audience, in the volume context or, under
serviceAccountTokenInSecrets, in the secrets (KEP-1855, KEP-5538)."
  (let* ((spec (and driver-object (gethash "spec" driver-object)))
         (attributes (when (and spec (eq t (gethash "podInfoOnMount" spec)))
                       (append (csi-pod-context pod)
                               (list (cons "csi.storage.k8s.io/ephemeral" (if ephemeral "true" "false"))))))
         (secrets nil))
    (when (and spec (vectorp (gethash "tokenRequests" spec)) (plusp (length (gethash "tokenRequests" spec))))
      (let ((entry (cons "csi.storage.k8s.io/serviceAccount.tokens"
                         (csi-driver-tokens store pod (gethash "name" (gethash "metadata" driver-object))))))
        (if (eq t (gethash "serviceAccountTokenInSecrets" spec))
            (push entry secrets)
            (setf attributes (append attributes (list entry))))))
    (values attributes secrets)))

(defun csi-driver-requires-republish-p (driver-object)
  "Whether a CSIDriver asks for its volumes to be published again periodically (requiresRepublish)."
  (and driver-object (eq t (gethash "requiresRepublish" (gethash "spec" driver-object (core-object))))))

(defparameter +csi-republish-seconds+ 60
  "How often a published volume of a requiresRepublish driver is published again, about as often
as upstream's kubelet syncs a Pod.")

(defvar *csi-republished* (make-hash-table :test #'equal)
  "When each (pod-uid volume-name) was last published again, in universal time.")

(defvar *csi-republished-lock* (bt:make-lock "gr8s CSI republish"))

(defun republish-csi-volumes (store pods &key (now (get-universal-time)))
  "Publish again, as upstream's kubelet does for a CSIDriver with requiresRepublish, every volume
this node has published for one of PODS whose driver asks for it, at most every
+CSI-REPUBLISH-SECONDS+, so the driver gets the Pod's refreshed service account tokens (KEP-1855).
A failure is logged and retried on the next pass. Returns the (pod-uid volume-name) published."
  (let ((done '()) (live '()))
    (loop for (directory . record) in (csi-volume-records)
          for parts = (reverse (remove "" (uiop:split-string (string-right-trim "/" directory) :separator '(#\/))
                                       :test #'string=))
          for name = (first parts)
          for uid = (fourth parts)
          for key = (list uid name)
          for pod = (find uid pods :key #'pod-uid :test #'equal)
          for driver = (gethash "driver" record)
          for driver-object = (and pod (stringp driver)
                                   (ignore-errors (get-core-resource store "csidrivers" nil driver)))
          when (csi-driver-requires-republish-p driver-object)
            do (push key live)
               (let ((last (bt:with-lock-held (*csi-republished-lock*) (gethash key *csi-republished*))))
                 (when (or (null last) (>= (- now last) +csi-republish-seconds+))
                   (bt:with-lock-held (*csi-republished-lock*) (setf (gethash key *csi-republished*) now))
                   (handler-case
                       (let ((pv-name (gethash "persistentVolume" record "")))
                         (if (plusp (length pv-name))
                             (materialize-persistent-csi-volume
                              store pod name (get-core-resource store "persistentvolumes" nil pv-name))
                             (let ((volume (find name (gethash "volumes" (gethash "spec" (pod-to-object pod)) #())
                                                 :key (lambda (volume) (gethash "name" volume)) :test #'equal)))
                               (when (and volume (gethash "csi" volume))
                                 (materialize-inline-csi-volume store pod volume))))
                         (push key done))
                     (error (condition)
                       (format *error-output* "gr8s: republishing CSI volume ~A of Pod ~A: ~A~%" name uid condition))))))
    (bt:with-lock-held (*csi-republished-lock*)
      (loop for key in (loop for key being the hash-keys of *csi-republished* collect key)
            unless (member key live :test #'equal)
              do (remhash key *csi-republished*)))
    (nreverse done)))

(defun csi-pod-context (pod)
  "Describe the consuming Pod, as a kubelet does for drivers that ask."
  (list (cons "csi.storage.k8s.io/pod.name" (pod-name pod))
        (cons "csi.storage.k8s.io/pod.namespace" (pod-namespace pod))
        (cons "csi.storage.k8s.io/pod.uid" (pod-uid pod))
        (cons "csi.storage.k8s.io/serviceAccount.name"
              (gethash "serviceAccountName" (gethash "spec" (pod-to-object pod)) "default"))))

(defun write-csi-volume-record (directory record)
  "Record a published volume durably first, so a crash can't lose how to undo it."
  (ensure-directories-exist directory)
  (with-open-file (stream (concatenate 'string directory "vol_data.json")
                          :direction :output :if-exists :supersede)
    (com.inuoe.jzon:stringify record :stream stream)))

(defun csi-fs-group-applies-p (policy fs-type access-modes)
  "Whether a Pod's fsGroup applies to a CSI volume under its CSIDriver's fsGroupPolicy, as the
kubelet decides (KEP-2317): File always, None never, and the default ReadWriteOnceWithFSType only
for a volume with an fsType and a ReadWriteOnce or ReadWriteOncePod access mode."
  (cond ((equal policy "File") t)
        ((equal policy "None") nil)
        (t (and (stringp fs-type) (plusp (length fs-type))
                (some (lambda (mode) (member mode '("ReadWriteOnce" "ReadWriteOncePod") :test #'equal))
                      (coerce (or access-modes #()) 'list))))))

(defun set-csi-volume-ownership (path group &optional change-policy)
  "Give the tree at PATH the fsGroup GROUP as the kubelet's SetVolumeOwnership does: each entry
owned by GROUP, readable and writable by it, and each directory setgid. Under OnRootMismatch, a
root that already has the group and those bits is left alone. Symbolic links are skipped."
  (let ((root (uiop:ensure-directory-pathname path)))
    (unless (and (equal change-policy "OnRootMismatch")
                 (let ((stat (sb-posix:stat (namestring root))))
                   (and (= group (sb-posix:stat-gid stat))
                        (= #o2070 (logand #o2070 (sb-posix:stat-mode stat))))))
      (labels ((own (pathname directory)
                 (let* ((name (namestring pathname))
                        (stat (sb-posix:lstat name))
                        (mode (sb-posix:stat-mode stat)))
                   (unless (= #o120000 (logand #o170000 mode))
                     (sb-posix:chown name (sb-posix:stat-uid stat) group)
                     (sb-posix:chmod name (logior (logand mode #o7777) #o060 (if directory #o2010 0)))))))
        (own root t)
        (uiop:collect-sub*directories
         root t t
         (lambda (directory)
           (unless (equal directory root) (own directory t))
           (dolist (file (uiop:directory-files directory)) (own file nil))))))))

(defun publish-csi-volume (pod name &key driver handle fs-type mount-flags access-mode attributes
                                      publish-context stage-secrets publish-secrets readonly fs-group
                                      persistent-volume requires-republish)
  "Stage and publish one volume for POD, returning the path to bind into its containers. FS-GROUP, when
the CSIDriver's fsGroupPolicy applies it, goes to a driver that takes volume_mount_group, and is
otherwise applied by changing the published tree's ownership. PERSISTENT-VOLUME, the PV's name, is
recorded so the volume can later be expanded. A volume already published is published again only
under REQUIRES-REPUBLISH, the CSIDriver's requiresRepublish, so the driver gets fresh tokens."
  (let* ((plugin (csi-plugin-for driver))
         (directory (csi-volume-directory (pod-uid pod) name))
         (target (concatenate 'string directory "mount"))
         (capability (csi-volume-capability fs-type mount-flags access-mode))
         (staging (and (csi-plugin-stage-unstage-p plugin) (csi-staging-path driver handle))))
    (when (and fs-group (csi-plugin-mount-group-p plugin))
      (setf (gr8s.csi.v1::volume-mount-group (gr8s.csi.v1::mount capability)) (princ-to-string fs-group)))
    (when (and requires-republish (nfs-target-mounted-p target))
      (funcall *csi-call* (csi-plugin-endpoint plugin) :publish
               (make-instance 'gr8s.csi.v1::node-publish-volume-request
                              :volume-id handle :publish-context publish-context
                              :staging-target-path (or staging "") :target-path target
                              :volume-capability capability :readonly (not (null readonly))
                              :secrets publish-secrets :volume-context attributes))
      (return-from publish-csi-volume (uiop:ensure-directory-pathname target)))
    (unless (nfs-target-mounted-p target)
      (write-csi-volume-record directory (core-object "driver" driver "volumeHandle" handle
                                                      "targetPath" target "stagingPath" (or staging "")
                                                      "persistentVolume" (or persistent-volume "")
                                                      "readOnly" (not (null readonly))))
      (when staging
        (ensure-directories-exist (uiop:ensure-directory-pathname staging))
        (funcall *csi-call* (csi-plugin-endpoint plugin) :stage
                 (make-instance 'gr8s.csi.v1::node-stage-volume-request
                                :volume-id handle :publish-context publish-context
                                :staging-target-path staging :volume-capability capability
                                :secrets stage-secrets :volume-context attributes)))
      (funcall *csi-call* (csi-plugin-endpoint plugin) :publish
               (make-instance 'gr8s.csi.v1::node-publish-volume-request
                              :volume-id handle :publish-context publish-context
                              :staging-target-path (or staging "") :target-path target
                              :volume-capability capability :readonly (not (null readonly))
                              :secrets publish-secrets :volume-context attributes))
      ;; A driver without VOLUME_MOUNT_GROUP leaves fsGroup to the kubelet, which owns the tree.
      (when (and fs-group (not readonly) (not (csi-plugin-mount-group-p plugin)))
        (set-csi-volume-ownership
         target fs-group
         (gethash "fsGroupChangePolicy" (gethash "securityContext" (gethash "spec" (pod-to-object pod)) (core-object))))))
    (uiop:ensure-directory-pathname target)))

(defun materialize-persistent-csi-volume (store pod name volume)
  "Publish a bound CSI PV once its required attachment has succeeded."
  (let* ((spec (gethash "spec" volume)) (source (gethash "csi" spec))
         (driver (gethash "driver" source)) (handle (gethash "volumeHandle" source))
         (driver-object (handler-case (get-core-resource store "csidrivers" nil driver)
                          (kubernetes-error () nil)))
         (attach-required (or (null driver-object)
                              (not (eq nil (gethash "attachRequired" (gethash "spec" driver-object) t)))))
         (attachment (when attach-required
                       (handler-case
                           (get-core-resource store "volumeattachments" nil
                                              (volume-attachment-name driver handle (or (pod-node-name pod) "")))
                         (kubernetes-error () nil))))
         (status (and attachment (gethash "status" attachment))))
    (when (and attach-required (not (and status (eq t (gethash "attached" status)))))
      ;; As upstream's VerifyExhaustedResource: an attach the driver refused for want of room
      ;; makes the node ask it again how many volumes it can take.
      (when (and (csi-attachment-resource-exhausted-p status) (csi-driver-allocatable-update-period store driver))
        (refresh-csi-plugin-allocatable store :driver driver))
      (error 'runtime-error :message (format nil "CSI volume ~A is not attached to this node yet" handle)))
    (multiple-value-bind (extra-attributes extra-secrets) (csi-driver-request-fields store pod driver-object nil)
      (let ((readonly (eq t (gethash "readOnly" source))))
        (values
         (publish-csi-volume
          pod name :driver driver :handle handle :fs-type (gethash "fsType" source)
          :mount-flags (gethash "mountOptions" spec)
          :access-mode (csi-access-mode (gethash "accessModes" spec) (csi-driver-multi-writer-p driver))
          :attributes (append (csi-hash-alist (gethash "volumeAttributes" source)) extra-attributes)
          :publish-context (and status (csi-hash-alist (gethash "attachmentMetadata" status)))
          :stage-secrets (csi-secret-data store (gethash "nodeStageSecretRef" source) nil)
          :publish-secrets (append (csi-secret-data store (gethash "nodePublishSecretRef" source) nil) extra-secrets)
          :readonly readonly
          :persistent-volume (gethash "name" (gethash "metadata" volume))
          :requires-republish (csi-driver-requires-republish-p driver-object)
          :fs-group (and (csi-fs-group-applies-p
                          (and driver-object (gethash "fsGroupPolicy" (gethash "spec" driver-object)))
                          (gethash "fsType" source) (gethash "accessModes" spec))
                         (pod-fs-group pod)))
         readonly)))))

(defun materialize-inline-csi-volume (store pod volume)
  "Publish a Pod's inline volume, which lives exactly as long as that Pod."
  (let* ((name (gethash "name" volume)) (source (gethash "csi" volume))
         (driver (gethash "driver" source))
         (driver-object (handler-case (get-core-resource store "csidrivers" nil driver)
                          (kubernetes-error ()
                            (error 'runtime-error :message (format nil "CSIDriver ~A does not exist" driver))))))
    (unless (find "Ephemeral" (gethash "volumeLifecycleModes" (gethash "spec" driver-object) #()) :test #'equal)
      (error 'runtime-error :message (format nil "CSIDriver ~A does not support inline volumes" driver)))
    (multiple-value-bind (extra-attributes extra-secrets) (csi-driver-request-fields store pod driver-object t)
      (let ((readonly (eq t (gethash "readOnly" source))))
        (values
         (publish-csi-volume
          pod name :driver driver
          :handle (format nil "csi-~A"
                          (string-downcase
                           (octets-to-hex
                            (ironclad:digest-sequence
                             :sha256 (trivial-utf-8:string-to-utf-8-bytes
                                      (format nil "~A~A" (pod-uid pod) name))))))
          :fs-type (gethash "fsType" source)
          ;; An inline volume is the Pod's alone, as a ReadWriteOnce one.
          :access-mode (csi-access-mode #("ReadWriteOnce") (csi-driver-multi-writer-p driver))
          :attributes (append (csi-hash-alist (gethash "volumeAttributes" source)) extra-attributes)
          :publish-secrets (append (csi-secret-data store (gethash "nodePublishSecretRef" source) (pod-namespace pod))
                                   extra-secrets)
          :readonly readonly
          :requires-republish (csi-driver-requires-republish-p driver-object)
          ;; An inline volume is the Pod's alone, as a ReadWriteOnce one.
          :fs-group (and (csi-fs-group-applies-p (gethash "fsGroupPolicy" (gethash "spec" driver-object))
                                                 (gethash "fsType" source) #("ReadWriteOnce"))
                         (pod-fs-group pod)))
         readonly)))))

(defun csi-volume-records ()
  "Return (DIRECTORY . RECORD) for every volume this node has published, across all Pods."
  (loop for path in (ignore-errors (directory (csi-kubelet-path "pods/*/volumes/kubernetes.io~~csi/*/vol_data.json")))
        for record = (ignore-errors (com.inuoe.jzon:parse path))
        when record
          collect (cons (namestring (uiop:pathname-directory-pathname path)) record)))

(defun cleanup-pod-csi-volumes (uid)
  "Unpublish UID's CSI volumes, unstaging each one no other Pod still uses.
A failure leaves the record behind, so the Pod's deletion retries it."
  (let* ((prefix (csi-kubelet-path "pods/~A/" uid))
         (records (csi-volume-records))
         (own (remove-if-not (lambda (entry) (uiop:string-prefix-p prefix (car entry))) records)))
    (loop for (directory . record) in own
          do (let* ((plugin (csi-plugin-for (gethash "driver" record)))
                    (handle (gethash "volumeHandle" record))
                    (staging (gethash "stagingPath" record "")))
               (funcall *csi-call* (csi-plugin-endpoint plugin) :unpublish
                        (make-instance 'gr8s.csi.v1::node-unpublish-volume-request
                                       :volume-id handle :target-path (gethash "targetPath" record)))
               (when (and (plusp (length staging))
                          (notany (lambda (entry)
                                    (and (not (equal directory (car entry)))
                                         (not (uiop:string-prefix-p prefix (car entry)))
                                         (equal staging (gethash "stagingPath" (cdr entry)))))
                                  records))
                 (funcall *csi-call* (csi-plugin-endpoint plugin) :unstage
                          (make-instance 'gr8s.csi.v1::node-unstage-volume-request
                                         :volume-id handle :staging-target-path staging)))
               (delete-file (concatenate 'string directory "vol_data.json"))
               ;; rmdir only: anything still inside belongs to the driver, not to us.
               (ignore-errors (sb-posix:rmdir (concatenate 'string directory "mount")))
               (ignore-errors (sb-posix:rmdir directory))))
    (dolist (relative '("volumes/kubernetes.io~csi/" "volumes/" ""))
      (ignore-errors (sb-posix:rmdir (concatenate 'string prefix relative))))))

;;; Volumes in use (status.volumesInUse)

(defun csi-volumes-in-use ()
  "The unique names of the CSI volumes this node has published, as the kubelet reports them
in status.volumesInUse: kubernetes.io/csi/DRIVER^HANDLE, sorted."
  (sort (remove-duplicates
         (loop for (nil . record) in (csi-volume-records)
               collect (gr8s.resources::csi-unique-volume-name (gethash "driver" record) (gethash "volumeHandle" record)))
         :test #'string=)
        #'string<))

;;; Volume expansion on the node (KEP-284, KEP-3107)

(defvar *csi-volume-expansions* (make-hash-table :test #'equal)
  "By PersistentVolume name, (capacity claim-uid error infeasible) for each expansion this node
has made or tried, kept until the claim's status shows the new capacity.")

(defvar *csi-volume-expansions-lock* (bt:make-lock "gr8s CSI volume expansions"))

(defparameter +csi-node-resizable-statuses+ '("" "NodeResizePending" "NodeResizeInProgress")
  "The claim allocatedResourceStatuses under which the kubelet grows a volume on the node.")

(defun csi-storage-bytes (quantity)
  "QUANTITY, a storage quantity, in bytes, or NIL when it isn't one."
  (and quantity (ignore-errors (gr8s.resources::storage-quantity quantity "storage"))))

(defun csi-claim-node-expansion-capacity (claim volume)
  "VOLUME's capacity when CLAIM, bound to it, waits for the node to grow its filesystem, as
the kubelet's node expander decides: the PV is larger than the claim's status capacity and
the claim's resize status leaves the node to finish it. NIL otherwise."
  (let* ((status (gethash "status" claim (core-object)))
         (pv-capacity (gethash "storage" (gethash "capacity" (gethash "spec" volume) (core-object))))
         (pv-bytes (csi-storage-bytes pv-capacity))
         (claim-bytes (csi-storage-bytes (gethash "storage" (gethash "capacity" status (core-object)))))
         (resize-status (gethash "storage" (gethash "allocatedResourceStatuses" status (core-object)) "")))
    (and pv-bytes claim-bytes (> pv-bytes claim-bytes)
         (member resize-status +csi-node-resizable-statuses+ :test #'equal)
         pv-capacity)))

(defun csi-infeasible-status-p (status)
  "True for the gRPC statuses after which the kubelet stops retrying an expansion:
InvalidArgument, NotFound and OutOfRange."
  (member status '(3 5 11)))

(defun expand-csi-volume (store volume record capacity)
  "Grow VOLUME's filesystem to CAPACITY with NodeExpandVolume on the path RECORD published it
at, as the kubelet's CSI plugin does, with the PV's nodeExpandSecretRef. A driver without
EXPAND_VOLUME needs nothing done. Returns (values error infeasible) on failure."
  (let* ((spec (gethash "spec" volume)) (source (gethash "csi" spec))
         (plugin (ignore-errors (csi-plugin-for (gethash "driver" source)))))
    (cond
      ((null plugin) (values (format nil "CSI driver ~A is not registered on this node" (gethash "driver" source)) nil))
      ((not (csi-plugin-expand-p plugin)) nil)
      (t
       (handler-case
           (progn
             (funcall *csi-call* (csi-plugin-endpoint plugin) :expand
                      (make-instance 'gr8s.csi.v1::node-expand-volume-request
                                     :volume-id (gethash "volumeHandle" source)
                                     :volume-path (gethash "targetPath" record)
                                     :staging-target-path (gethash "stagingPath" record "")
                                     :capacity-range (make-instance 'gr8s.csi.v1::capacity-range
                                                                    :required-bytes (csi-storage-bytes capacity))
                                     :volume-capability (csi-volume-capability
                                                         (gethash "fsType" source) (gethash "mountOptions" spec)
                                                         (csi-access-mode (gethash "accessModes" spec)
                                                                          (csi-plugin-multi-writer-p plugin)))
                                     :secrets (csi-secret-data store (gethash "nodeExpandSecretRef" source) nil)))
             nil)
         (csi-rpc-error (condition)
           (values (princ-to-string condition) (and (csi-infeasible-status-p (csi-rpc-error-status condition)) t)))
         (error (condition) (values (princ-to-string condition) nil)))))))

(defun expand-csi-volumes (store)
  "Grow each persistent CSI volume this node has published whose claim waits for the node,
once per volume and capacity, and return what to report: a (volume claim-uid capacity error
infeasible) list for every expansion whose claim doesn't show it yet."
  (let ((seen '()) (reports '()))
    (loop for (nil . record) in (csi-volume-records)
          for name = (gethash "persistentVolume" record "")
          when (and (plusp (length name)) (not (eq t (gethash "readOnly" record)))
                    (not (member name seen :test #'string=)))
            do (push name seen)
               (let* ((volume (ignore-errors (get-core-resource store "persistentvolumes" nil name)))
                      (ref (and volume (gethash "claimRef" (gethash "spec" volume))))
                      (claim (and ref (ignore-errors (get-core-resource store "persistentvolumeclaims"
                                                                        (gethash "namespace" ref) (gethash "name" ref)))))
                      (claim-uid (and claim (gethash "uid" (gethash "metadata" claim))))
                      (capacity (and claim (equal claim-uid (gethash "uid" ref))
                                     (csi-claim-node-expansion-capacity claim volume))))
                 (when capacity
                   (let ((done (bt:with-lock-held (*csi-volume-expansions-lock*)
                                 (gethash name *csi-volume-expansions*))))
                     ;; A success is reported until the claim shows it; a failure is retried, unless infeasible.
                     (unless (and done (equal capacity (first done)) (equal claim-uid (second done))
                                  (or (null (third done)) (fourth done)))
                       (multiple-value-bind (error infeasible) (expand-csi-volume store volume record capacity)
                         (setf done (list capacity claim-uid error infeasible))
                         (bt:with-lock-held (*csi-volume-expansions-lock*)
                           (setf (gethash name *csi-volume-expansions*) done))))
                     (push (cons name done) reports)))))
    ;; Forget expansions the claims now show, or whose volumes are gone from this node.
    (bt:with-lock-held (*csi-volume-expansions-lock*)
      (loop for name in (loop for name being the hash-keys of *csi-volume-expansions* collect name)
            unless (assoc name reports :test #'string=)
              do (remhash name *csi-volume-expansions*)))
    (nreverse reports)))
