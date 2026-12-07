;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;; Durable, pod-scoped CPU and NUMA admission. Never repin an admitted Pod.
(in-package #:gr8s.kubelet)

(defvar *cpu-manager-policy-options* nil
  "The static CPU manager's options, from --cpu-manager-policy-options: full-pcpus-only and strict-cpu-reservation.")

(defstruct (node-resource-manager (:constructor %make-node-resource-manager))
  topology policy topology-policy (topology-scope "container") topology-options reserved checkpoint checkpoint-present-p cpu-state-path devices runtime store
  policy-options
  ;; KEP-1769: Static pins a Guaranteed Pod's memory to its NUMA nodes; None leaves memory alone.
  (memory-policy "Static")
  (allocations (core-object)) (lock (bt:make-lock "node resource allocations")))

(defun reject-node-resource-admission (reason control &rest arguments)
  "Reject a Pod permanently when its requested resource affinity cannot fit."
  (error 'gr8s.runtime:resource-admission-error :reason reason :message (apply #'format nil control arguments)))

(defun resource-pod-spec (pod) (gethash "spec" (pod-to-object pod)))
(defun resource-pod-containers (pod)
  (let ((spec (resource-pod-spec pod)))
    (coerce (concatenate 'vector (gethash "initContainers" spec #()) (gethash "containers" spec #())) 'list)))

(defun resource-container-request (container resource)
  (let ((quantity (container-resource-quantity container "requests" resource)))
    (if quantity (container-quantity-value quantity) 0)))

(defun resource-container-stages (spec)
  "Concurrent container sets, including restartable init containers in each later stage."
  (let ((sidecars nil) (stages nil))
    (loop for container across (gethash "initContainers" spec #())
          do (push (cons container (copy-list sidecars)) stages)
             (when (equal "Always" (gethash "restartPolicy" container)) (push container sidecars)))
    (nreverse (cons (append sidecars (coerce (gethash "containers" spec #()) 'list)) stages))))

(defun resource-exclusive-count (manager spec container)
  "Only whole CPU requests in Guaranteed Pods are eligible for exclusive allocation."
  (let ((cpu (resource-container-request container "cpu")))
    (if (and (equal "static" (node-resource-manager-policy manager))
             (equal "Guaranteed" (pod-spec-qos-class spec)) (integerp cpu) (plusp cpu)) cpu 0)))

(defun resource-request-snapshot (spec)
  (let ((result (core-object)))
    (maphash (lambda (resource value) (setf (gethash resource result) (policy-value-string value)))
             (pod-spec-resource-totals spec))
    result))

(defun resource-container-request-snapshot (pod)
  (let ((result (core-object)))
    (dolist (container (resource-pod-containers pod))
      (setf (gethash (gethash "name" container) result)
            (copy-core-object (gethash "requests" (gethash "resources" container (core-object)) (core-object)))))
    result))

(defun resource-used-cpus (manager)
  (loop for plan being the hash-values of (node-resource-manager-allocations manager)
        append (coerce (gethash "cpus" plan #()) 'list)))

(defun resource-strict-cpu-reservation-p (manager)
  "Whether MANAGER keeps its reserved CPUs out of the shared pool too (KEP-4540)."
  (member "strict-cpu-reservation" (node-resource-manager-policy-options manager) :test #'equal))

(defun resource-shared-cpus (manager)
  "Return the CPUs shared containers may use: the online ones no container holds exclusively, less
the reserved ones under strict-cpu-reservation, as upstream's static policy then confines Burstable
and BestEffort containers to the rest."
  (sort (set-difference (set-difference (coerce (gethash "online" (node-resource-manager-topology manager)) 'list)
                                        (resource-used-cpus manager))
                        (and (resource-strict-cpu-reservation-p manager) (node-resource-manager-reserved manager)))
        #'<))

(defun resource-manager-config (manager)
  (let ((config (core-object "policy" (node-resource-manager-policy manager)
                             "topologyPolicy" (node-resource-manager-topology-policy manager)
                             "reserved" (format-cpu-set (node-resource-manager-reserved manager))
                             "topology" (node-resource-manager-topology manager))))
    ;; Only when it differs from the default, so an older checkpoint still matches.
    (unless (equal "Static" (node-resource-manager-memory-policy manager))
      (setf (gethash "memoryPolicy" config) (node-resource-manager-memory-policy manager)))
    ;; Only when set, so a checkpoint written before policy options existed still matches.
    (when (node-resource-manager-policy-options manager)
      (setf (gethash "policyOptions" config) (coerce (node-resource-manager-policy-options manager) 'vector)))
    config))

(defun resource-cpu-core (manager cpu)
  "Return the (socket core) a logical CPU belongs to, or (cpu) when the topology doesn't say."
  (let ((entry (gethash (write-to-string cpu) (or (gethash "cpus" (node-resource-manager-topology manager)) (core-object)))))
    (if (and (hash-table-p entry) (integerp (gethash "core" entry)))
        (list (gethash "socket" entry 0) (gethash "core" entry))
        (list :cpu cpu))))

(defun resource-cpu-core-groups (manager cpus)
  "Group CPUS by physical core: an alist of core key to its CPUs, both in ascending order."
  (let ((groups nil))
    (dolist (cpu (sort (copy-list cpus) #'<))
      (let* ((key (resource-cpu-core manager cpu)) (group (assoc key groups :test #'equal)))
        (if group (setf (cdr group) (append (cdr group) (list cpu))) (push (list key cpu) groups))))
    (sort (nreverse groups) #'< :key #'second)))

(defun resource-threads-per-core (manager)
  "The logical CPUs per physical core on this node, as the most any core has."
  (loop for (nil . cpus) in (resource-cpu-core-groups manager (coerce (gethash "online" (node-resource-manager-topology manager)) 'list))
        maximize (length cpus)))

(defun resource-full-pcpus-only-p (manager)
  (member "full-pcpus-only" (node-resource-manager-policy-options manager) :test #'equal))

(defun resource-pick-cpus (manager candidates n)
  "Choose N exclusive CPUs from CANDIDATES as upstream's static policy does: whole free physical
cores first, so siblings aren't shared with another container, then single CPUs; under
full-pcpus-only, whole cores only. Returns NIL when they don't fit."
  (cond
    ((zerop n) nil)
    ((< (length candidates) n) nil)
    (t
     (let* ((online (coerce (gethash "online" (node-resource-manager-topology manager)) 'list))
            (whole (loop for (key . cpus) in (resource-cpu-core-groups manager candidates)
                         for siblings = (loop for cpu in online when (equal key (resource-cpu-core manager cpu)) collect cpu)
                         when (subsetp siblings cpus) collect cpus))
            (chosen nil))
       (dolist (cpus whole)
         (when (<= (+ (length chosen) (length cpus)) n)
           (setf chosen (append chosen cpus))))
       (when (and (< (length chosen) n) (not (resource-full-pcpus-only-p manager)))
         (dolist (cpu (sort (set-difference candidates chosen) #'<))
           (when (< (length chosen) n) (setf chosen (append chosen (list cpu))))))
       (and (= (length chosen) n) (sort chosen #'<))))))

(defun config-without-memory-totals (config)
  "CONFIG less each NUMA node's MemTotal and distances. The kernel reports MemTotal a few kB
differently from one boot to the next, and no reservation is keyed on it;
VALIDATE-RESOURCE-CHECKPOINT checks that the reservations still fit. Distances only order
new placements, and checkpoints from before they were read have none."
  (let* ((copy (gr8s.resources::copy-core-object config))
         (topology (and (hash-table-p copy) (gethash "topology" copy)))
         (nodes (and (hash-table-p topology) (gethash "nodes" topology))))
    (when (vectorp nodes)
      (map nil (lambda (node) (when (hash-table-p node) (remhash "memory" node) (remhash "distances" node))) nodes))
    copy))

(defun save-node-resource-checkpoint (manager)
  "Write the authoritative reservations before exposing any new exclusive CPU."
  (ensure-directories-exist (node-resource-manager-checkpoint manager))
  (gr8s.store::write-text-atomically
   (node-resource-manager-checkpoint manager)
   (com.inuoe.jzon:stringify (core-object "version" 1 "config" (resource-manager-config manager)
                                         "allocations" (node-resource-manager-allocations manager))))
  ;; KubeVirt reads policyName from this conventional path to discover CPUManager.
  ;; This is a compatibility report; allocations.json remains authoritative.
  (when (node-resource-manager-cpu-state-path manager)
    (let ((entries (core-object)))
      (maphash (lambda (uid plan)
                 (let ((containers (core-object)))
                   (maphash (lambda (name allocation)
                              (when (plusp (length (gethash "cpus" allocation #())))
                                (setf (gethash name containers) (format-cpu-set (coerce (gethash "cpus" allocation) 'list)))))
                            (gethash "containers" plan))
                   (when (plusp (hash-table-count containers)) (setf (gethash uid entries) containers))))
               (node-resource-manager-allocations manager))
      (ensure-directories-exist (node-resource-manager-cpu-state-path manager))
      (gr8s.store::write-text-atomically
       (node-resource-manager-cpu-state-path manager)
       (com.inuoe.jzon:stringify (core-object "policyName" (node-resource-manager-policy manager)
                                             "defaultCpuSet" (format-cpu-set (resource-shared-cpus manager)) "entries" entries))))))

(defun parse-reserved-memory (text)
  "Parse --reserved-memory as upstream's kubelet does: NUMA node reservations separated by ';', each
NODE:RESOURCE=QUANTITY[,RESOURCE=QUANTITY...] with RESOURCE memory or hugepages-SIZE, as
((node . ((resource . bytes) ...)) ...), a node given twice adding up."
  (let ((reservations '()))
    (dolist (part (remove "" (mapcar (lambda (piece) (string-trim " " piece))
                                     (uiop:split-string (or text "") :separator '(#\;)))
                          :test #'equal))
      (let* ((colon (position #\: part))
             (node (and colon (ignore-errors (parse-integer part :end colon)))))
        (unless (and node (>= node 0))
          (error "--reserved-memory ~S: expected NUMA-NODE:RESOURCE=QUANTITY,..." part))
        (dolist (item (uiop:split-string (subseq part (1+ colon)) :separator '(#\,)))
          (let* ((equals (position #\= item))
                 (resource (and equals (string-trim " " (subseq item 0 equals))))
                 (quantity (and equals (ignore-errors (container-quantity-value
                                                       (parse-container-quantity (string-trim " " (subseq item (1+ equals)))))))))
            (unless (and resource (or (equal resource "memory") (hugepage-size resource)))
              (error "--reserved-memory ~S: only memory and hugepages-<size> may be reserved" item))
            (unless (and (realp quantity) (>= quantity 0))
              (error "--reserved-memory ~S: invalid quantity" item))
            (let* ((entry (or (assoc node reservations) (car (push (list node) reservations))))
                   (held (assoc resource (cdr entry) :test #'equal)))
              (if held
                  (incf (cdr held) (ceiling quantity))
                  (push (cons resource (ceiling quantity)) (cdr entry))))))))
    (sort reservations #'< :key #'car)))

(defun apply-reserved-memory (topology reservations)
  "A copy of TOPOLOGY whose NUMA nodes' memory and hugepage capacity lack RESERVATIONS, as upstream's
memory manager takes them out of each node's allocatable (KEP-1769). Refuses a reservation on a
node that doesn't exist or larger than what the node has."
  (let ((copy (gr8s.resources::copy-core-object topology)))
    (loop for (node . amounts) in reservations
          for entry = (find node (gethash "nodes" copy) :key (lambda (entry) (gethash "id" entry)))
          do (unless entry (error "--reserved-memory names NUMA node ~D, which this machine doesn't have" node))
             (loop for (resource . bytes) in amounts
                   do (if (equal resource "memory")
                          (let ((left (- (gethash "memory" entry 0) bytes)))
                            (when (minusp left)
                              (error "--reserved-memory reserves more memory than NUMA node ~D has" node))
                            (setf (gethash "memory" entry) left))
                          (let* ((pages (gethash "hugepages" entry (gr8s.resources::core-object)))
                                 (left (- (parse-integer (gethash resource pages "0")) bytes)))
                            (when (minusp left)
                              (error "--reserved-memory reserves more ~A than NUMA node ~D has" resource node))
                            (setf (gethash resource pages) (write-to-string left)
                                  (gethash "hugepages" entry) pages)))))
    copy))

(defun make-node-resource-manager (directory &key (policy "none") (topology-policy "none") (topology-scope "container")
                                                 topology-policy-options reserved-cpus
                                                 topology devices runtime store cpu-state-path
                                                 (policy-options *cpu-manager-policy-options*)
                                                 (memory-policy "Static") reserved-memory)
  "Restore only checkpoints matching the configured policies and physical topology. RESERVED-MEMORY,
--reserved-memory's text, comes out of each NUMA node's memory; MEMORY-POLICY None pins no memory."
  (unless (member policy '("none" "static") :test #'equal) (error "Unsupported CPU manager policy ~A" policy))
  (unless (member memory-policy '("None" "Static") :test #'equal)
    (error "Unsupported memory manager policy ~A: expected None or Static" memory-policy))
  (dolist (option policy-options)
    (unless (member option '("full-pcpus-only" "strict-cpu-reservation") :test #'equal)
      (error "Unsupported CPU manager policy option ~A" option))
    (unless (equal policy "static") (error "CPU manager policy option ~A requires the static policy" option)))
  (unless (member topology-policy +topology-manager-policies+ :test #'equal) (error "Unsupported topology manager policy ~A" topology-policy))
  (unless (member topology-scope '("container" "pod") :test #'equal) (error "Unsupported topology manager scope ~A" topology-scope))
  (let* ((topology (let ((found (or topology (discover-resource-topology))))
                     (if reserved-memory (apply-reserved-memory found (parse-reserved-memory reserved-memory)) found)))
         (online (coerce (gethash "online" topology) 'list)) (reserved (parse-cpu-set (or reserved-cpus "")))
         (manager (%make-node-resource-manager
                   :topology topology :policy policy :topology-policy topology-policy
                   :topology-scope topology-scope
                   :topology-options (parse-topology-policy-options topology-policy-options)
                   :reserved reserved
                   :devices devices :runtime runtime :store store :cpu-state-path cpu-state-path
                   :policy-options policy-options :memory-policy memory-policy
                   :checkpoint (merge-pathnames "resources/allocations.json" (uiop:ensure-directory-pathname directory)))))
    (unless (subsetp reserved online) (error "Reserved CPUs must be online"))
    (check-topology-manager-machine manager)
    (when (and (equal policy "static") (or (null reserved) (= (length reserved) (length online))))
      (error "Static CPU policy requires --reserved-cpus and at least one exclusive CPU"))
    (setf (node-resource-manager-checkpoint-present-p manager) (not (null (probe-file (node-resource-manager-checkpoint manager)))))
    (when (node-resource-manager-checkpoint-present-p manager)
      (let ((root (com.inuoe.jzon:parse (node-resource-manager-checkpoint manager))))
        (unless (and (eql 1 (gethash "version" root)) (hash-table-p (gethash "allocations" root)))
          (error "Invalid resource-manager checkpoint"))
        (unless (gr8s.store::json-value-equal-p (config-without-memory-totals (gethash "config" root))
                                                (config-without-memory-totals (resource-manager-config manager)))
          (when (plusp (hash-table-count (gethash "allocations" root)))
            (error "Resource policies or topology changed with live reservations; drain this node first")))
        (setf (node-resource-manager-allocations manager) (gethash "allocations" root))))
    (validate-resource-checkpoint manager)
    manager))

(defun resource-pins-memory-p (manager)
  "Whether MANAGER's memory manager pins memory, as its Static policy does."
  (equal "Static" (node-resource-manager-memory-policy manager)))

(defun resource-numa-distances (manager)
  "((ID . DISTANCES) ...) of MANAGER's NUMA nodes under prefer-closest-numa-nodes, else NIL."
  (when (getf (node-resource-manager-topology-options manager) :prefer-closest-numa-nodes)
    (map 'list (lambda (node) (cons (gethash "id" node) (gethash "distances" node)))
         (gethash "nodes" (node-resource-manager-topology manager)))))

(defun check-topology-manager-machine (manager)
  "Refuse a topology manager this machine can't serve, as upstream's NewManager does: more NUMA
nodes than max-allowable-numa-nodes, or prefer-closest-numa-nodes without their distances."
  (when (resource-topology-aligns-p manager)
    (let ((nodes (gethash "nodes" (node-resource-manager-topology manager)))
          (options (node-resource-manager-topology-options manager)))
      (when (> (length nodes) (getf options :max-allowable-numa-nodes))
        (error "Topology manager unsupported on machines with more than ~D NUMA Nodes"
               (getf options :max-allowable-numa-nodes)))
      (when (and (getf options :prefer-closest-numa-nodes)
                 (notevery (lambda (node) (vectorp (gethash "distances" node))) nodes))
        (error "Cannot discover NUMA topology: error getting NUMA distances")))))

(defun resource-topology-aligns-p (manager)
  "Whether MANAGER's topology manager aligns resources to NUMA nodes: any policy but none."
  (not (equal "none" (node-resource-manager-topology-policy manager))))

(defun resource-topology-strict-p (manager)
  "Whether MANAGER's policy admits only a preferred hint, which every aligned resource then honours."
  (member (node-resource-manager-topology-policy manager) '("restricted" "single-numa-node") :test #'equal))

(defun resource-plan-nodes (plan)
  "The NUMA nodes PLAN is aligned to, ascending, or NIL. Checkpoints from before plans could
span NUMA nodes name one node."
  (let ((nodes (gethash "nodes" plan)))
    (cond ((vectorp nodes) (coerce nodes 'list))
          ((integerp (gethash "node" plan)) (list (gethash "node" plan))))))

(defun resource-container-plan-nodes (plan name)
  "The NUMA nodes PLAN aligns its container NAME to: the container's own at container scope,
else the Pod's."
  (let* ((allocation (gethash name (gethash "containers" plan (core-object))))
         (nodes (and (hash-table-p allocation) (gethash "nodes" allocation))))
    (if (vectorp nodes) (coerce nodes 'list) (resource-plan-nodes plan))))

(defun resource-nodes-cpus (manager nodes)
  "The logical CPUs local to the NUMA NODES."
  (numa-mask-union (mapcar (lambda (node) (topology-node-cpus (node-resource-manager-topology manager) node)) nodes)))

;;; Topology hints (KEP-693): what each manager could serve on which NUMA nodes.

(defun cpu-topology-hints (manager available reusable request)
  "The CPU manager's hints for REQUEST exclusive CPUs from AVAILABLE, keeping REUSABLE (CPUs
this Pod already holds and may reuse) within the mask, as upstream's generateCPUTopologyHints."
  (let ((ids (remove-if-not (lambda (node) (topology-node-cpus (node-resource-manager-topology manager) node))
                            (topology-node-ids (node-resource-manager-topology manager)))))
    (capacity-topology-hints
     ids request
     (lambda (mask) (length (resource-nodes-cpus manager mask)))
     (lambda (mask) (let ((local (resource-nodes-cpus manager mask)))
                      (+ (length reusable) (count-if (lambda (cpu) (member cpu local)) available))))
     :fits (lambda (mask) (subsetp reusable (resource-nodes-cpus manager mask))))))

(defun resource-plan-memory-groups (plan)
  "((NODES . AMOUNTS) ...): the memory PLAN pins to each group of NUMA nodes. A Pod-scope plan
pins all of it to its nodes; a container-scope plan records each group it uses."
  (when (resource-plan-pinned-p plan)
    (let ((groups (gethash "memoryGroups" plan)))
      (if (vectorp groups)
          (map 'list (lambda (group) (cons (coerce (gethash "nodes" group) 'list) (gethash "memory" group))) groups)
          (let ((nodes (resource-plan-nodes plan)) (memory (gethash "memory" plan)))
            (when (and nodes (hash-table-p memory) (plusp (hash-table-count memory)))
              (list (cons nodes memory))))))))

(defun resource-memory-groups (manager &optional except-uid)
  "((NODES . AMOUNTS) ...) for each group of NUMA nodes a reservation pins memory to, but EXCEPT-UID's."
  (loop for uid being the hash-keys of (node-resource-manager-allocations manager) using (hash-value plan)
        unless (equal uid except-uid) append (resource-plan-memory-groups plan)))

(defun memory-mask-usable-p (groups mask)
  "Whether memory may be pinned to MASK beside GROUPS, as upstream's memory manager allows: a
single NUMA node not grouped with others, or a group of nodes that no other group and no
single-node reservation shares."
  (if (= 1 (length mask))
      (notany (lambda (group) (and (member (first mask) (car group)) (> (length (car group)) 1))) groups)
      (every (lambda (node)
               (every (lambda (group) (or (not (member node (car group))) (equal (car group) mask))) groups))
             mask)))

(defun memory-mask-free (manager groups mask resource)
  "RESOURCE's memory or hugepages on MASK not pinned by GROUPS."
  (- (loop for node in mask sum (topology-node-memory (node-resource-manager-topology manager) node resource))
     (loop for (nodes . amounts) in groups
           when (subsetp nodes mask) sum (gethash resource amounts 0))))

(defun memory-topology-hint-list (manager groups requests &key (usable-groups groups))
  "The memory manager's hints for REQUESTS, an alist of memory or hugepage resource to bytes:
every mask that USABLE-GROUPS allow whose memory beside GROUPS holds them, preferred when
narrowest, as calculateHints."
  (let ((topology (node-resource-manager-topology manager)))
    (flet ((all-fit (mask amount-in)
             (if (every (lambda (entry) (>= (funcall amount-in mask (car entry)) (cdr entry))) requests) 1 0)))
      (capacity-topology-hints
       (topology-node-ids topology) 1
       (lambda (mask) (all-fit mask (lambda (mask resource)
                                      (loop for node in mask sum (topology-node-memory topology node resource)))))
       (lambda (mask) (all-fit mask (lambda (mask resource) (memory-mask-free manager groups mask resource))))
       :fits (lambda (mask) (memory-mask-usable-p usable-groups mask))))))

(defun memory-topology-hints (manager requests &optional except-uid)
  "Each of REQUESTS' resources with the memory manager's hints for them all."
  (when requests
    (let ((hints (memory-topology-hint-list manager (resource-memory-groups manager except-uid) requests)))
      (loop for (resource . nil) in requests collect (cons resource hints)))))

(defun pod-memory-requests (requests)
  "The memory and hugepage entries of the resource totals REQUESTS, an alist, by name."
  (sort (loop for resource being the hash-keys of requests using (hash-value amount)
              when (and (or (equal resource "memory") (hugepage-size resource)) (realp amount) (plusp amount))
                collect (cons resource amount))
        #'string< :key #'car))

(defun device-numa-ids (device)
  (let ((topology (dp::topology device)))
    (and topology (mapcar #'dp::id (dp::nodes topology)))))

(defun device-in-mask-p (device mask)
  "Whether DEVICE is local to any NUMA node of MASK; one without topology is local to none."
  (intersection (device-numa-ids device) mask))

(defun device-topology-hints (manager plugin available reusable request)
  "The device manager's hints for REQUEST of PLUGIN's devices from the IDs AVAILABLE, keeping
REUSABLE within the mask, or :ANY when none of its devices has a NUMA node, as upstream's
generateDeviceTopologyHints."
  (let* ((devices (device-plugin-devices plugin))
         (ids (or (numa-mask-union (mapcar #'device-numa-ids devices))
                  (topology-node-ids (node-resource-manager-topology manager)))))
    (flet ((device (id) (find id devices :key #'dp::id :test #'equal)))
      (if (notany #'device-numa-ids devices)
          :any
          (capacity-topology-hints
           ids request
           (lambda (mask) (count-if (lambda (device) (device-in-mask-p device mask)) devices))
           (lambda (mask)
             (+ (count-if (lambda (id) (device-numa-ids (device id))) reusable)
                (count-if (lambda (id) (device-in-mask-p (device id) mask)) available)))
           :fits (lambda (mask)
                   (every (lambda (id) (let ((device (device id)))
                                         (or (null (device-numa-ids device)) (device-in-mask-p device mask))))
                          reusable)))))))

(defun pod-foreign-device-ids (devices pod resource)
  "RESOURCE's device IDs reserved by Pods other than POD."
  (loop for uid being the hash-keys of (device-plugin-manager-allocations devices) using (hash-value containers)
        unless (equal uid (pod-uid pod))
          append (loop for resources being the hash-values of containers
                       append (coerce (gethash "ids" (gethash resource resources (core-object)) #()) 'list))))

(defun pod-device-requests (manager pod)
  "((RESOURCE . COUNT) ...): the most of each device-plugin resource POD's containers use at once."
  (let ((devices (node-resource-manager-devices manager)))
    (when devices
      (sort (loop for resource being the hash-keys of (device-plugin-manager-plugins devices)
                  for peak = (loop for stage in (resource-container-stages (resource-pod-spec pod))
                                   maximize (loop for container in stage sum (resource-container-request container resource)))
                  when (plusp peak) collect (cons resource peak))
            #'string< :key #'car))))

(defun pod-device-topology-hints (manager pod device-requests)
  "Each requested device resource with the device manager's hints for POD."
  (let ((devices (node-resource-manager-devices manager)))
    (loop for (resource . count) in device-requests
          for plugin = (gethash resource (device-plugin-manager-plugins devices))
          for foreign = (pod-foreign-device-ids devices pod resource)
          collect (cons resource
                        (device-topology-hints
                         manager plugin
                         (loop for device in (device-plugin-devices plugin)
                               when (and (equal "Healthy" (dp::health device))
                                         (not (member (dp::id device) foreign :test #'equal)))
                                 collect (dp::id device))
                         '() count)))))

(defun resource-pod-devices-fit-p (manager pod nodes device-requests strict)
  "Whether POD's peak device requests fit in healthy free devices: those on NODES when STRICT,
or any of them (on NODES first) otherwise; reservations it already holds must stay on NODES."
  (let ((devices (node-resource-manager-devices manager)))
    (loop for (resource . peak) in device-requests
          for plugin = (gethash resource (device-plugin-manager-plugins devices))
          for foreign = (pod-foreign-device-ids devices pod resource)
          always (and (>= (count-if (lambda (device)
                                      (and (equal "Healthy" (dp::health device))
                                           (not (member (dp::id device) foreign :test #'equal))
                                           (or (not strict) (device-on-numa-node-p device nodes))))
                                    (device-plugin-devices plugin))
                          peak)
                      (loop for resources being the hash-values of (gethash (pod-uid pod) (device-plugin-manager-allocations devices) (core-object))
                            for reservation = (gethash resource resources)
                            always (or (null reservation) (not strict)
                                       (every (lambda (id) (let ((device (find id (device-plugin-devices plugin) :key #'dp::id :test #'equal)))
                                                             (and device (device-on-numa-node-p device nodes))))
                                              (gethash "ids" reservation))))))))

(defun best-memory-hint (hints)
  "Upstream's findBestHint: preferred over not, then the narrowest."
  (let ((best nil))
    (dolist (hint hints best)
      (when (or (null best)
                (and (topology-hint-preferred hint) (not (topology-hint-preferred best)))
                (and (eq (topology-hint-preferred hint) (topology-hint-preferred best))
                     (numa-mask-narrower-p (topology-hint-mask hint) (topology-hint-mask best))))
        (setf best hint)))))

(defun resource-memory-nodes (manager pod hint memory-requests
                              &key (groups (resource-memory-groups manager (pod-uid pod))) (usable-groups groups))
  "The NUMA nodes POD's memory is pinned to under the merged HINT, as upstream's static memory
manager allocates: HINT when its free memory holds MEMORY-REQUESTS, else the best memory hint
containing it; with no affinity, the best memory hint. Refuses the Pod when there is none, or
when the hint was preferred and the one found isn't."
  (if (null memory-requests)
      (topology-hint-mask hint)
      (let* ((hints (memory-topology-hint-list manager groups memory-requests :usable-groups usable-groups))
             (mask (topology-hint-mask hint))
             (chosen (cond ((null mask) (best-memory-hint hints))
                           ((and (memory-mask-usable-p usable-groups mask)
                                 (every (lambda (entry) (>= (memory-mask-free manager groups mask (car entry)) (cdr entry)))
                                        memory-requests))
                            hint)
                           (t (best-memory-hint (remove-if-not (lambda (candidate) (subsetp mask (topology-hint-mask candidate)))
                                                               hints))))))
        (when (or (null chosen) (and (topology-hint-preferred hint) (not (topology-hint-preferred chosen))))
          (reject-node-resource-admission "UnexpectedAdmissionError"
                                          "No NUMA nodes with enough free memory for ~A/~A~@[ include ~{~D~^,~}~]"
                                          (pod-namespace pod) (pod-name pod) mask))
        (topology-hint-mask chosen))))

(defun resource-pick-aligned-cpus (manager available nodes n strict)
  "N exclusive CPUs from AVAILABLE: as many as fit from the CPUs of the NUMA NODES first, then
the rest, as upstream's allocateCPUs; only from NODES when STRICT. NIL when they don't fit."
  (if (null nodes)
      (resource-pick-cpus manager available n)
      (let* ((aligned (intersection available (resource-nodes-cpus manager nodes)))
             (k (min n (length aligned))))
        (or (resource-pick-cpus manager aligned n)
            (unless strict
              (let ((first (and (plusp k) (resource-pick-cpus manager aligned k))))
                (if (and (plusp k) (null first))
                    (resource-pick-cpus manager available n)
                    (let ((rest (resource-pick-cpus manager (set-difference available first) (- n k))))
                      (and (or (= k n) rest) (sort (append first rest) #'<))))))))))

(defun resource-plan-pinned-p (plan)
  "Whether PLAN confines its Pod's CPUs and memory to its NUMA node. Checkpoints from before the
flag pinned every Pod with a node, so a missing flag means pinned."
  (not (eq :false (gethash "pinned" plan t))))

(defun resource-pod-requests-devices-p (manager requests)
  "Whether REQUESTS, a Pod's resource totals, ask for any device-plugin resource."
  (let ((devices (node-resource-manager-devices manager)))
    (and devices
         (loop for resource being the hash-keys of (device-plugin-manager-plugins devices)
               thereis (let ((amount (gethash resource requests)))
                         (and (realp amount) (plusp amount)))))))

(defun resource-node-shared-cpus-fit-p (manager pod nodes pool pod-pool-p)
  "A NUMA-pinned shared container must retain at least one runnable CPU on its NUMA NODES."
  (or (not (equal "static" (node-resource-manager-policy manager)))
      (let ((needed (or (and (not pod-pool-p)
                             (some (lambda (c) (zerop (resource-exclusive-count manager (resource-pod-spec pod) c)))
                                   (resource-pod-containers pod)))
                        (loop for plan being the hash-values of (node-resource-manager-allocations manager)
                              thereis (and (intersection nodes (resource-plan-nodes plan))
                                           (resource-plan-pinned-p plan)
                                           (loop for allocation being the hash-values of (gethash "containers" plan)
                                                 thereis (zerop (length (gethash "cpus" allocation)))))))))
        (or (not needed)
            (set-difference (intersection (resource-shared-cpus manager) (resource-nodes-cpus manager nodes)) pool)))))

(defun resource-container-resource-names (container)
  (let ((resources (gethash "resources" container (core-object))) (names '()))
    (dolist (field '("requests" "limits") names)
      (let ((table (gethash field resources)))
        (when (hash-table-p table)
          (maphash (lambda (name value) (declare (ignore value)) (pushnew name names :test #'equal)) table))))))

(defun container-memory-requests (container)
  "((RESOURCE . BYTES) ...): CONTAINER's memory and hugepage requests, by name."
  (sort (loop for resource in (resource-container-resource-names container)
              for amount = (resource-container-request container resource)
              when (and (or (equal resource "memory") (hugepage-size resource)) (realp amount) (plusp amount))
                collect (cons resource amount))
        #'string< :key #'car))

(defun container-device-requests (manager container)
  "((RESOURCE . COUNT) ...): CONTAINER's device-plugin requests, by name."
  (let ((devices (node-resource-manager-devices manager)))
    (when devices
      (sort (loop for resource being the hash-keys of (device-plugin-manager-plugins devices)
                  for count = (resource-container-request container resource)
                  when (plusp count) collect (cons resource count))
            #'string< :key #'car))))

(defun amounts-table (amounts)
  (let ((table (core-object)))
    (loop for (resource . amount) in amounts do (setf (gethash resource table) amount))
    table))

(defun plan-container-scope-pod-resources (manager pod available strict)
  "Plan POD as upstream's topology manager does at container scope (KEP-693): each container,
init containers first, gets its own hint from every manager's hints for that container alone,
and its CPUs, memory and devices are placed by it before the next container's turn. CPUs a
finished init container held may be reused, as the static CPU policy's cpusToReuse; memory
groups count every container of the Pod, and free memory those that run beside it."
  (let* ((spec (resource-pod-spec pod)) (uid (pod-uid pod))
         (policy (node-resource-manager-topology-policy manager))
         (ids (topology-node-ids (node-resource-manager-topology manager)))
         (static (equal "static" (node-resource-manager-policy manager)))
         (strict-cpus (and strict (resource-topology-strict-p manager)))
         (device-strict (resource-topology-strict-p manager))
         (devices (node-resource-manager-devices manager))
         (foreign-groups (resource-memory-groups manager uid))
         (taken '()) (reuse '())
         (placed '())                   ; ((NAME :nodes N :memory AMOUNTS :devices ((RESOURCE . IDS) ...)) ...)
         (containers (core-object)))
    (flet ((refuse (reason)
             (reject-node-resource-admission reason "Resources cannot be allocated with Topology locality for ~A/~A"
                                             (pod-namespace pod) (pod-name pod))))
      (dolist (container (resource-pod-containers pod))
        (let* ((name (gethash "name" container))
               (n (resource-exclusive-count manager spec container))
               (memory-requests (and strict (resource-pins-memory-p manager) (container-memory-requests container)))
               (device-requests (container-device-requests manager container))
               (beside (remove-if-not (lambda (entry) (device-container-conflicts-p pod name (car entry))) placed))
               (own-groups (loop for (nil . info) in placed
                                 when (and (getf info :nodes) (getf info :memory))
                                   collect (cons (getf info :nodes) (amounts-table (getf info :memory)))))
               (beside-groups (loop for (nil . info) in beside
                                    when (and (getf info :nodes) (getf info :memory))
                                      collect (cons (getf info :nodes) (amounts-table (getf info :memory)))))
               (free (set-difference available taken))
               (device-choices
                 (loop for (resource . count) in device-requests
                       for plugin = (gethash resource (device-plugin-manager-plugins devices))
                       for foreign = (pod-foreign-device-ids devices pod resource)
                       for own = (loop for (nil . info) in placed append (cdr (assoc resource (getf info :devices) :test #'equal)))
                       for busy = (loop for (nil . info) in beside append (cdr (assoc resource (getf info :devices) :test #'equal)))
                       for healthy = (loop for device in (device-plugin-devices plugin)
                                           when (and (equal "Healthy" (dp::health device))
                                                     (not (member (dp::id device) foreign :test #'equal)))
                                             collect (dp::id device))
                       collect (list resource count plugin
                                     (set-difference healthy own :test #'equal)
                                     (intersection (set-difference own busy :test #'equal) healthy :test #'equal))))
               (hint (multiple-value-bind (merged admit)
                         (merge-topology-hints
                          policy ids
                          (append (when (and static (plusp n)) (list (cons "cpu" (cpu-topology-hints manager free reuse n))))
                                  (when memory-requests
                                    (let ((hints (memory-topology-hint-list manager (append foreign-groups beside-groups) memory-requests
                                                                            :usable-groups (append foreign-groups own-groups))))
                                      (loop for (resource . nil) in memory-requests collect (cons resource hints))))
                                  (loop for (resource count plugin available reusable) in device-choices
                                        collect (cons resource (device-topology-hints manager plugin available reusable count))))
                          :distances (resource-numa-distances manager))
                       (unless admit (refuse "TopologyAffinityError"))
                       merged))
               (mask (topology-hint-mask hint))
               (cpus (when (plusp n)
                       (or (resource-pick-aligned-cpus manager (union free reuse) mask n strict-cpus)
                           (refuse (if mask "TopologyAffinityError" "OutOfcpu")))))
               (nodes (if strict
                          (or (resource-memory-nodes manager pod hint memory-requests
                                                     :groups (append foreign-groups beside-groups)
                                                     :usable-groups (append foreign-groups own-groups))
                              ids)
                          mask)))
          (setf taken (union taken cpus))
          ;; As updateCPUsToReuse: a regular init container's CPUs are free again once it
          ;; ends; any other container keeps what it takes.
          (if (and (find container (gethash "initContainers" spec #()))
                   (not (equal "Always" (gethash "restartPolicy" container))))
              (setf reuse (union reuse cpus))
              (setf reuse (set-difference reuse cpus)))
          ;; Which devices the container will get, so later containers' hints see them.
          (let ((chosen (loop for (resource count plugin available reusable) in device-choices
                              collect (let* ((candidates (append reusable available))
                                             (local (remove-if-not (lambda (id) (device-on-numa-node-p
                                                                                 (find id (device-plugin-devices plugin) :key #'dp::id :test #'equal)
                                                                                 nodes))
                                                                   candidates))
                                             (ordered (if device-strict local (append local (set-difference candidates local :test #'equal)))))
                                        (when (< (length ordered) count) (refuse "UnexpectedAdmissionError"))
                                        (cons resource (subseq ordered 0 count))))))
            (push (list name :nodes nodes :memory memory-requests :devices chosen) placed))
          (setf (gethash name containers)
                (core-object "cpus" (coerce (sort (copy-list cpus) #'<) 'vector)
                             "memory" (amounts-table memory-requests)
                             "nodes" (and nodes (coerce nodes 'vector))))))
      (setf placed (nreverse placed))
      ;; A pinned container without exclusive CPUs runs on its NUMA nodes' shared CPUs.
      (when (and strict static)
        (dolist (entry placed)
          (when (zerop (length (gethash "cpus" (gethash (car entry) containers))))
            (unless (resource-node-shared-cpus-fit-p manager pod (getf (cdr entry) :nodes) taken nil)
              (refuse "TopologyAffinityError")))))
      (let* ((stages (resource-container-stages spec))
             (groups (remove-duplicates (loop for (nil . info) in placed when (getf info :memory) collect (getf info :nodes))
                                        :test #'equal))
             (all-nodes (numa-mask-union (loop for (nil . info) in placed collect (getf info :nodes))))
             (memory (core-object)))
        (when (and strict (resource-pins-memory-p manager))
          (loop for (resource . amount) in (pod-memory-requests (pod-spec-resource-totals spec))
                do (setf (gethash resource memory) amount)))
        (core-object "node" (and (= 1 (length all-nodes)) (first all-nodes))
                     "nodes" (and all-nodes (coerce all-nodes 'vector))
                     "scope" "container"
                     "cpus" (coerce (sort (copy-list taken) #'<) 'vector)
                     "memory" memory
                     ;; Each group's memory is what the containers pinned to it use at once.
                     "memoryGroups"
                     (coerce (loop for group in groups
                                   collect (let ((amounts (core-object)))
                                             (dolist (stage stages)
                                               (let ((usage (core-object)))
                                                 (dolist (container stage)
                                                   (let ((info (cdr (assoc (gethash "name" container) placed :test #'equal))))
                                                     (when (equal group (getf info :nodes))
                                                       (loop for (resource . amount) in (getf info :memory)
                                                             do (incf (gethash resource usage 0) amount)))))
                                                 (maphash (lambda (resource amount)
                                                            (setf (gethash resource amounts) (max amount (gethash resource amounts 0))))
                                                          usage)))
                                             (core-object "nodes" (coerce group 'vector) "memory" amounts)))
                             'vector)
                     "containers" containers "requests" (resource-request-snapshot spec)
                     "containerRequests" (resource-container-request-snapshot pod)
                     "pinned" (if strict t :false)
                     "podLevelMemory" :false
                     "podLevel" :false)))))

(defun plan-node-pod-resources (manager pod)
  "Choose a common affinity and stage reusable CPU pool while the manager lock is held."
  (let* ((spec (resource-pod-spec pod)) (stages (resource-container-stages spec))
         (count (loop for stage in stages maximize (loop for c in stage sum (resource-exclusive-count manager spec c))))
         (pod-cpu (let ((resources (gethash "resources" spec)))
                    (resource-container-request (core-object "resources" resources) "cpu")))
         (pod-pool-p (and (equal "static" (node-resource-manager-policy manager))
                          (equal "Guaranteed" (pod-spec-qos-class spec)) (integerp pod-cpu) (plusp pod-cpu)))
         (count (if pod-pool-p (max count pod-cpu) count))
         (available (sort (set-difference (resource-shared-cpus manager) (node-resource-manager-reserved manager)) #'<))
         (requests (pod-spec-resource-totals spec))
         ;; As upstream, the CPU and memory managers pin only Guaranteed Pods to NUMA nodes; the
         ;; device manager still aligns any Pod's plugin devices (KEP-1769).
         (pinned (equal "Guaranteed" (pod-spec-qos-class spec)))
         (aligned (resource-topology-aligns-p manager))
         (strict (and aligned pinned))
         (memory-requests (and strict (resource-pins-memory-p manager) (pod-memory-requests requests)))
         (device-requests (pod-device-requests manager pod))
         (static (equal "static" (node-resource-manager-policy manager)))
         (hint (make-topology-hint nil t))
         (nodes nil) (pool nil) (containers (core-object)) (memory (core-object)))
    ;; As upstream's full-pcpus-only: a container takes whole physical cores or is refused.
    (when (resource-full-pcpus-only-p manager)
      (let ((threads (resource-threads-per-core manager)))
        (dolist (stage stages)
          (dolist (container stage)
            (let ((n (resource-exclusive-count manager spec container)))
              (when (and (plusp n) (plusp threads) (/= 0 (mod n threads)))
                (reject-node-resource-admission "SMTAlignmentError"
                                                "SMT Alignment Error: requested ~D cpus not multiple cpus per core = ~D"
                                                n threads)))))))
    ;; KEP-693 at container scope, upstream's default: each container its own hint. A Pod
    ;; budget shared between its containers is one placement, so it keeps Pod scope.
    (when (and aligned (not pod-pool-p) (equal "container" (node-resource-manager-topology-scope manager)))
      (return-from plan-node-pod-resources (plan-container-scope-pod-resources manager pod available strict)))
    ;; KEP-693 at Pod scope: one hint for the whole Pod from every manager's hints.
    (when aligned
      (multiple-value-bind (merged admit)
          (merge-topology-hints
           (node-resource-manager-topology-policy manager)
           (topology-node-ids (node-resource-manager-topology manager))
           (append (when (and static (plusp count)) (list (cons "cpu" (cpu-topology-hints manager available '() count))))
                   (memory-topology-hints manager memory-requests (pod-uid pod))
                   (pod-device-topology-hints manager pod device-requests))
           :distances (resource-numa-distances manager))
        (unless admit
          (reject-node-resource-admission "TopologyAffinityError"
                                          "Resources cannot be allocated with Topology locality for ~A/~A"
                                          (pod-namespace pod) (pod-name pod)))
        (setf hint merged)))
    (setf nodes (if strict
                    (resource-memory-nodes manager pod hint memory-requests)
                    (topology-hint-mask hint)))
    ;; A pinned Pod with no affinity -- one NUMA node, or no aligned resource under
    ;; single-numa-node -- is confined to every node, which is no confinement at all.
    (when (and strict (null nodes))
      (setf nodes (topology-node-ids (node-resource-manager-topology manager))))
    (unless (zerop count)
      (setf pool (resource-pick-aligned-cpus manager available (topology-hint-mask hint) count
                                             (and strict (resource-topology-strict-p manager))))
      (unless pool
        (reject-node-resource-admission (if (topology-hint-mask hint) "TopologyAffinityError" "OutOfcpu")
                                        "No common CPU, memory, hugepage and device placement is available for ~A/~A"
                                        (pod-namespace pod) (pod-name pod))))
    (unless (and (resource-pod-devices-fit-p manager pod (topology-hint-mask hint) device-requests
                                             (resource-topology-strict-p manager))
                 (or (not strict) (resource-node-shared-cpus-fit-p manager pod nodes pool pod-pool-p)))
      (reject-node-resource-admission (if (topology-hint-mask hint) "TopologyAffinityError" "OutOfcpu")
                                      "No common CPU, memory, hugepage and device placement is available for ~A/~A"
                                      (pod-namespace pod) (pod-name pod)))
    ;; Init containers may reuse the final application pool; restartable init
    ;; containers keep their slice in every stage after they start.
    (dolist (stage stages)
      (let* ((fixed (loop for c in stage for old = (gethash (gethash "name" c) containers)
                          when old append (coerce (gethash "cpus" old #()) 'list)))
             (remaining (set-difference pool fixed)))
        (dolist (container stage)
          (let* ((name (gethash "name" container)) (n (resource-exclusive-count manager spec container)))
            (unless (gethash name containers)
              (let ((selected (or (resource-pick-cpus manager remaining n) (subseq (sort remaining #'<) 0 n))))
                (setf remaining (set-difference remaining selected)
                      (gethash name containers) (core-object "cpus" (coerce selected 'vector) "memory" (core-object)))))))
        ))
    (when pod-pool-p
      (dolist (container (resource-pod-containers pod))
        (let* ((name (gethash "name" container)) (allocation (gethash name containers)))
          (when (zerop (length (gethash "cpus" allocation)))
            (let* ((concurrent (remove-duplicates
                                (loop for stage in stages when (find container stage)
                                      append (loop for other in stage
                                                   append (coerce (gethash "cpus" (gethash (gethash "name" other) containers)) 'list)))))
                   (shared (sort (set-difference pool concurrent) #'<)))
              (unless shared (reject-node-resource-admission "OutOfcpu" "Pod CPU budget leaves no CPUs for its shared containers"))
              (setf (gethash "cpus" allocation) (coerce shared 'vector)
                    (gethash "shared" allocation) t))))))
    (when strict
      (maphash (lambda (resource amount)
                 (when (or (equal resource "memory") (hugepage-size resource)) (setf (gethash resource memory) amount))) requests)
      (dolist (container (resource-pod-containers pod))
        (let ((allocation (gethash (gethash "name" container) containers)))
          (maphash (lambda (resource amount)
                     (declare (ignore amount))
                     (let ((requested (resource-container-request container resource)))
                       (when (plusp requested) (setf (gethash resource (gethash "memory" allocation)) requested)))) memory))))
    (core-object "node" (and (= 1 (length nodes)) (first nodes))
                 "nodes" (and nodes (coerce nodes 'vector))
                 "cpus" (coerce pool 'vector) "memory" memory "containers" containers "requests" (resource-request-snapshot spec)
                 "containerRequests" (resource-container-request-snapshot pod)
                 "pinned" (if strict t :false)
                 "podLevelMemory" (if (and strict (gethash "memory" (or (pod-level-resource-list spec "requests") (core-object)))) t :false)
                 "podLevel" (if pod-pool-p t :false))))

(defun prepare-node-pod-resources (manager pod)
  "Reserve all providers durably, then exclude new dedicated CPUs from shared containers."
  ;; Snapshot application can admit a Pod before the periodic worker runs.
  (when (and (node-resource-manager-runtime manager) (node-resource-manager-store manager))
    (reconcile-node-resource-manager manager :repair nil))
  (bt:with-lock-held ((node-resource-manager-lock manager))
    (unless (gethash (pod-uid pod) (node-resource-manager-allocations manager))
      (let* ((devices (node-resource-manager-devices manager))
             (plan (if devices
                       (bt:with-lock-held ((device-plugin-manager-allocation-lock devices))
                         (bt:with-lock-held ((device-plugin-manager-lock devices)) (plan-node-pod-resources manager pod)))
                       (plan-node-pod-resources manager pod))))
        (when devices
          (reserve-pod-plugin-devices devices pod
                                      (lambda (container) (resource-container-plan-nodes plan (gethash "name" container)))
                                      :strict (resource-topology-strict-p manager)))
        (setf (gethash (pod-uid pod) (node-resource-manager-allocations manager)) plan)))
    (save-node-resource-checkpoint manager)
    (when (or (equal "static" (node-resource-manager-policy manager))
              (resource-topology-aligns-p manager))
      (reconcile-node-cpu-sets manager)))
  t)

(defun node-container-resources (manager pod container &optional resources)
  "Overlay CPU/memory affinities on every CRI create and update, including resize."
  (let* ((resources (or resources (cri-linux-container-resources
                                 (container-with-pod-level-limits (resource-pod-spec pod) container)
                                 (resource-pod-spec pod))))
         (plan (gethash (pod-uid pod) (node-resource-manager-allocations manager)))
         (allocation (and plan (gethash (gethash "name" container) (gethash "containers" plan))))
         (debug (find (gethash "name" container) (gethash "ephemeralContainers" (resource-pod-spec pod) #())
                      :key (lambda (entry) (gethash "name" entry)) :test #'equal))
         (target (and debug plan (gethash (gethash "targetContainerName" debug)
                                          (gethash "containers" plan))))
         ;; Debug containers consume no new reservation. They share the target
         ;; container or the Pod's existing dedicated pool, never a foreign Pod's CPUs.
         (cpus (or (and allocation (coerce (gethash "cpus" allocation #()) 'list))
                   (and debug plan (coerce (or (and target (gethash "cpus" target)) (gethash "cpus" plan)) 'list))))
         ;; Only a pinned plan confines the container's CPUs and memory to its NUMA nodes.
         (nodes (and plan (resource-plan-pinned-p plan)
                     (resource-container-plan-nodes plan (if (and debug (not allocation))
                                                             (gethash "targetContainerName" debug)
                                                             (gethash "name" container))))))
    (when (equal "static" (node-resource-manager-policy manager))
      (let ((shared (resource-shared-cpus manager)))
        (when nodes (setf shared (intersection shared (resource-nodes-cpus manager nodes))))
        (unless (or cpus shared) (reject-node-resource-admission "OutOfcpu" "NUMA affinity has no shared CPUs"))
        (setf (gr8s.cri.v1::cpuset-cpus resources) (format-cpu-set (or cpus shared)))))
    ;; Only the Static memory manager confines memory to the NUMA nodes (KEP-1769).
    (when (and nodes (resource-pins-memory-p manager))
      (setf (gr8s.cri.v1::cpuset-mems resources) (format-cpu-set nodes)))
    ;; Prioritise OOM kills by QoS the way the kubelet does, so the kernel
    ;; sacrifices BestEffort before Burstable before Guaranteed under memory
    ;; pressure instead of treating every container's default score of 0 alike.
    (setf (gr8s.cri.v1::oom-score-adj resources)
          (container-oom-score-adj (pod-spec-qos-class (resource-pod-spec pod))
                                   container (node-memory-capacity-bytes)))
    resources))

(defun update-node-container-affinity (manager pod container id)
  "A container may exit between ListContainers and UpdateContainerResources."
  (let ((socket (containerd-runtime-socket-path (node-resource-manager-runtime manager))))
    (handler-case
        (cri-update-container-resources socket id (node-container-resources manager pod container))
      (error (failure)
        (multiple-value-bind (status absent)
            (handler-case (values (cri-container-status socket id) nil)
              (ag-grpc:grpc-status-error (condition)
                (values nil (= ag-grpc:+grpc-status-not-found+ (ag-grpc:grpc-status-error-code condition))))
              (error () (values nil nil)))
          (unless (or absent (and status (= gr8s.cri.v1::+containerstate-container_exited+ (cri-container-info-state status))))
            (error failure)))))))

(defun repair-node-cpu-sets (manager)
  "Periodic/release repair must leave lifecycle cleanup able to make progress.
Admission still calls the strict reconciler before starting a dedicated container."
  (handler-case (reconcile-node-cpu-sets manager)
    (error (condition) (format *error-output* "gr8s CPU affinity repair will retry: ~A~%" condition))))

(defun reconcile-node-cpu-sets (manager)
  "Apply affinities to existing live containers before admitting exclusive work."
  (let ((runtime (node-resource-manager-runtime manager)) (store (node-resource-manager-store manager)))
    (when (and runtime store)
      (dolist (pod (list-pods store))
        (let ((sandbox (containerd-owned-sandbox runtime (pod-uid pod))))
          (when sandbox
            (dolist (summary (containerd-containers runtime sandbox))
              (when (= gr8s.cri.v1::+containerstate-container_running+ (cri-container-summary-state summary))
                (let ((container (find (cdr (assoc +gr8s-container-label+ (cri-container-summary-labels summary) :test #'equal))
                                       (append (resource-pod-containers pod)
                                               (coerce (gethash "ephemeralContainers" (resource-pod-spec pod) #()) 'list))
                                       :key (lambda (c) (gethash "name" c)) :test #'equal)))
                  (when container
                    (let* ((state (load-container-lifecycle-state runtime (pod-uid pod)))
                           (entry (gethash (gethash "name" container) (gethash "containers" state)))
                           (applied (and entry (gethash "appliedResources" entry))))
                      (when applied
                        (setf container (copy-core-object container) (gethash "resources" container) applied)))
                    (update-node-container-affinity manager pod container (cri-container-summary-id summary))))))))))))

(defun release-node-pod-resources (manager pod)
  "Return CPUs and NUMA reservations only after native cleanup has completed."
  (bt:with-lock-held ((node-resource-manager-lock manager))
    (when (remhash (pod-uid pod) (node-resource-manager-allocations manager))
      (save-node-resource-checkpoint manager)
      (repair-node-cpu-sets manager))))

;;; gr8s reserves what it uses itself (podster-7wx4): on a control-plane node the leader's
;;; process can use cores the scheduler would otherwise hand to Pods, as the kubelet's
;;; system-reserved and kube-reserved do, but measured rather than configured.

(defparameter +self-usage-window+ 300
  "Seconds over which gr8s's own CPU use is averaged before it is reserved.")
(defparameter +self-cpu-headroom+ 5/4 "The reserved CPU over the average use.")
(defparameter +self-cpu-step+ 1/10 "Reserved CPU is rounded up to this many cores.")
(defparameter +self-memory-step+ (* 64 1024 1024) "Reserved memory is rounded up to this.")
(defparameter +self-cpu-hysteresis+ 1/5
  "Cores the reservation must move by before the report changes: each change is a write.")
(defparameter +self-memory-hysteresis+ (* 256 1024 1024))

(defstruct self-usage
  (time nil) (cpu-seconds nil) (cores nil)
  (reserved-cpu 0) (reserved-memory 0))

(defvar *self-usage* (make-self-usage))

(defun process-cpu-seconds ()
  "CPU seconds this process has used, user and system."
  (let* ((text (with-open-file (in #P"/proc/self/stat") (read-line in)))
         ;; The command may hold spaces and parentheses: fields follow the last ")".
         (fields (uiop:split-string (string-left-trim " " (subseq text (1+ (position #\) text :from-end t))))
                                    :separator " "))
         (ticks (sb-alien:alien-funcall (sb-alien:extern-alien "sysconf" (function sb-alien:long sb-alien:int)) 2)))
    ;; utime and stime, the 14th and 15th fields, are the 12th and 13th after the command.
    (/ (+ (parse-integer (nth 11 fields)) (parse-integer (nth 12 fields))) ticks)))

(defun process-resident-bytes ()
  "This process's resident memory."
  (with-open-file (in #P"/proc/self/status")
    (loop for line = (read-line in nil) while line
          when (uiop:string-prefix-p "VmRSS:" line)
            return (* 1024 (parse-integer line :start (length "VmRSS:") :junk-allowed t))
          finally (return 0))))

(defun self-usage-sample (usage cpu-seconds now)
  "USAGE with a sample of CPU-SECONDS used by NOW (seconds): the average cores used,
weighted toward recent samples over +SELF-USAGE-WINDOW+."
  (let ((next (copy-self-usage usage)))
    (when (and (self-usage-time usage) (> now (self-usage-time usage)))
      (let* ((elapsed (- now (self-usage-time usage)))
             (cores (max 0 (/ (- cpu-seconds (self-usage-cpu-seconds usage)) elapsed)))
             (weight (- 1 (exp (- (/ elapsed +self-usage-window+))))))
        (setf (self-usage-cores next)
              (if (self-usage-cores usage)
                  (+ (self-usage-cores usage) (* weight (- cores (self-usage-cores usage))))
                  cores))))
    (setf (self-usage-time next) now (self-usage-cpu-seconds next) cpu-seconds)
    next))

(defun round-up (amount step) (* step (ceiling amount step)))

(defun self-usage-reserve (usage resident)
  "USAGE with what to reserve for gr8s itself, given RESIDENT bytes: changed only
when it has moved past the hysteresis, so a report that wobbles isn't rewritten."
  (let ((next (copy-self-usage usage))
        (cpu (round-up (* +self-cpu-headroom+ (or (self-usage-cores usage) 0)) +self-cpu-step+))
        (memory (round-up resident +self-memory-step+)))
    (when (>= (abs (- cpu (self-usage-reserved-cpu usage))) +self-cpu-hysteresis+)
      (setf (self-usage-reserved-cpu next) cpu))
    (when (>= (abs (- memory (self-usage-reserved-memory usage))) +self-memory-hysteresis+)
      (setf (self-usage-reserved-memory next) memory))
    next))

(defun note-self-usage ()
  "Sample this process and return what it reserves: (values cores bytes)."
  (let ((usage (self-usage-reserve (self-usage-sample *self-usage* (process-cpu-seconds)
                                                      (/ (get-internal-real-time) internal-time-units-per-second))
                                   (process-resident-bytes))))
    (setf *self-usage* usage)
    (values (self-usage-reserved-cpu usage) (self-usage-reserved-memory usage))))

(defun cpu-quantity-string (cores)
  "CORES as a quantity: whole cores as a count, else millicores."
  (if (integerp cores) (write-to-string cores) (format nil "~Dm" (round (* 1000 cores)))))

(defun node-ephemeral-storage-allocatable (capacity)
  "Ephemeral storage allocatable from CAPACITY, a quantity string: the node filesystem less the
amount below which the kubelet evicts for disk pressure, as upstream's allocatable subtracts the
hard nodefs.available eviction threshold, so Pods aren't placed on the space eviction keeps free
(KEP-361)."
  (let ((bytes (ignore-errors (container-quantity-value (parse-container-quantity capacity)))))
    (and (realp bytes)
         (policy-value-string (max 0 (- (floor bytes) +disk-eviction-threshold-bytes+)) :binary))))

(defun node-resource-capacity-entries (manager &key allocatable)
  "Report actual capacity; allocatable subtracts explicit CPU reservations and what
gr8s itself uses on this node, and from ephemeral storage the disk eviction threshold."
  (when manager
    (let* ((topology (node-resource-manager-topology manager))
           (cpus (length (gethash "online" topology)))
           (memory (loop for node in (topology-node-ids topology) sum (topology-node-memory topology node "memory")))
           (capacity (node-reported-capacity)))
      (if allocatable
          (multiple-value-bind (self-cpu self-memory) (note-self-usage)
            (setf (gethash "cpu" capacity)
                  (cpu-quantity-string (max 0 (- cpus (length (node-resource-manager-reserved manager)) self-cpu)))
                  (gethash "memory" capacity) (write-to-string (max 0 (- memory self-memory))))
            (let ((storage (gethash "ephemeral-storage" capacity)))
              (when storage
                (let ((left (node-ephemeral-storage-allocatable storage)))
                  (when left (setf (gethash "ephemeral-storage" capacity) left))))))
          (setf (gethash "cpu" capacity) (write-to-string cpus)
                (gethash "memory" capacity) (write-to-string memory)))
      (loop for name being the hash-keys of capacity using (hash-value amount) collect (cons name amount)))))

(defun node-resource-resize-verdict (manager pod)
  "Affinity reservations remain immutable for a UID; require replacement to resize them."
  (bt:with-lock-held ((node-resource-manager-lock manager))
    (let ((plan (gethash (pod-uid pod) (node-resource-manager-allocations manager))))
      (when (and plan
                 (or (plusp (length (gethash "cpus" plan))) (resource-plan-nodes plan))
                 (or (not (gr8s.store::json-value-equal-p (gethash "requests" plan) (resource-request-snapshot (resource-pod-spec pod))))
                     (not (gr8s.store::json-value-equal-p (gethash "containerRequests" plan) (resource-container-request-snapshot pod)))))
        (values "Infeasible" "Replace this Pod to change its dedicated CPU or NUMA reservation")))))

(defun resource-container-executing-p (runtime summary)
  "Only an authoritative Exited/NotFound result permits releasing an affinity."
  (handler-case
      (/= gr8s.cri.v1::+containerstate-container_exited+
          (cri-container-info-state (cri-container-status (containerd-runtime-socket-path runtime) (cri-container-summary-id summary))))
    (ag-grpc:grpc-status-error (condition) (/= ag-grpc:+grpc-status-not-found+ (ag-grpc:grpc-status-error-code condition)))
    (error () t)))

(defun reconcile-node-resource-manager (manager &key (repair t))
  "Release terminal reservations only after no assigned container can execute."
  (when manager
    (bt:with-lock-held ((node-resource-manager-lock manager))
      (let* ((store (node-resource-manager-store manager)) (runtime (node-resource-manager-runtime manager))
             (pods (list-pods store)) (released nil))
        (maphash
         (lambda (uid plan)
           (declare (ignore plan))
           (let ((pod (find uid pods :key #'pod-uid :test #'equal)))
             (when (or (null pod) (deletion-requested-p pod) (terminal-pod-phase-p (gethash "phase" (or (pod-observed-status store pod) (core-object)))))
               (let ((sandbox (containerd-owned-sandbox runtime uid)))
                 (unless (and sandbox (some (lambda (summary) (resource-container-executing-p runtime summary))
                                            (containerd-containers runtime sandbox)))
                   (push uid released)
                   (when (and pod (node-resource-manager-devices manager))
                     (release-plugin-devices (node-resource-manager-devices manager) pod)))))))
         (node-resource-manager-allocations manager))
        (dolist (uid released) (remhash uid (node-resource-manager-allocations manager)))
        (when released (save-node-resource-checkpoint manager))
        (when (and repair (equal "static" (node-resource-manager-policy manager))) (repair-node-cpu-sets manager))))))

(defun validate-resource-checkpoint (manager)
  "Fail closed on malformed, overlapping, offline or reserved CPU assignments."
  (let ((seen nil) (online (coerce (gethash "online" (node-resource-manager-topology manager)) 'list)))
    (maphash
     (lambda (uid plan)
       (declare (ignore uid))
       (unless (and (hash-table-p plan) (vectorp (gethash "cpus" plan))
                    (hash-table-p (gethash "containers" plan)) (hash-table-p (gethash "requests" plan)))
         (error "Invalid allocation in resource checkpoint"))
       (let ((pool (coerce (gethash "cpus" plan) 'list)) (nodes (resource-plan-nodes plan)))
         (unless (and (every (lambda (cpu) (and (integerp cpu) (member cpu online))) pool)
                      (= (length pool) (length (remove-duplicates pool)))
                      (not (intersection pool seen)) (not (intersection pool (node-resource-manager-reserved manager)))
                      (every #'integerp nodes)
                      (subsetp nodes (topology-node-ids (node-resource-manager-topology manager))))
           (error "Invalid or overlapping CPU affinity in resource checkpoint"))
         (setf seen (append pool seen))
         (maphash (lambda (name allocation)
                    (declare (ignore name))
                    (unless (and (hash-table-p allocation) (vectorp (gethash "cpus" allocation))
                                 (subsetp (coerce (gethash "cpus" allocation) 'list) pool))
                      (error "Container affinity is outside its checkpointed Pod CPU pool"))
                    (let ((nodes (gethash "nodes" allocation)))
                      (unless (or (null nodes) (eq nodes :null)
                                  (and (vectorp nodes) (every #'integerp nodes)
                                       (subsetp (coerce nodes 'list) (topology-node-ids (node-resource-manager-topology manager)))))
                        (error "Invalid container NUMA affinity in resource checkpoint"))))
                  (gethash "containers" plan))))
     (node-resource-manager-allocations manager))
    ;; Memory is pinned to single NUMA nodes or to groups of them that don't overlap. A node's
    ;; memory total is not part of the configuration compared at restore, so a node that
    ;; shrank below what is pinned to it is caught here.
    (let ((groups (resource-memory-groups manager)))
      (dolist (group (remove-duplicates (mapcar #'car groups) :test #'equal))
        (unless (memory-mask-usable-p (remove group groups :key #'car :test #'equal) group)
          (error "NUMA memory groups in resource checkpoint overlap; drain this node first"))
        (unless (>= (memory-mask-free manager groups group "memory") 0)
          (error "NUMA node~:[s~;~] ~{~D~^,~} no longer ha~:*~:*~:[ve~;s~]~* the memory reserved; drain this node first"
                 (= 1 (length group)) group))))))

(defun verify-node-resource-recovery (manager)
  "Refuse to reset affinity for live containers when its authoritative file is missing."
  (when (and (not (node-resource-manager-checkpoint-present-p manager))
             (node-resource-manager-runtime manager)
             (or (equal "static" (node-resource-manager-policy manager))
                 (resource-topology-aligns-p manager))
             (some (lambda (summary) (= gr8s.cri.v1::+containerstate-container_running+ (cri-container-summary-state summary)))
                   (cri-list-containers (containerd-runtime-socket-path (node-resource-manager-runtime manager))
                                        :labels (list (cons +gr8s-managed-label+ "true")))))
    (error "Resource checkpoint is missing while managed containers are running; drain this node before resetting affinity")))

(defun node-pod-device-config (manager pod container)
  "Carry the admitted affinity through late registration and every Allocate retry."
  (let ((node (bt:with-lock-held ((node-resource-manager-lock manager))
                (let ((plan (gethash (pod-uid pod) (node-resource-manager-allocations manager))))
                  (unless plan (device-plugin-error "Pod has no resource admission reservation"))
                  (resource-container-plan-nodes plan (gethash "name" container))))))
    (device-plugin-container-config (node-resource-manager-devices manager) pod container
                                    :numa-node node :strict (resource-topology-strict-p manager))))
