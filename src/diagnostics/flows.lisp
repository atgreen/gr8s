;;;; SPDX-License-Identifier: MIT
(in-package #:gr8s-diagnose)

;;; Recent NetworkPolicy drops as evidence (podster-e9a.4). A gr8s cluster serves
;;; its nodes' flow events at /apis/gr8s.io/v1/flows; on any other cluster that
;;; read fails, and a Pod's report simply has no flow evidence.

(defun flows-list-from-text (text)
  "The flow events in TEXT, one JSON object per line, as a list object whose items
carry their Pod's namespace as metadata, the way the snapshot getter indexes lists."
  (object "items"
          (coerce (loop for line in (uiop:split-string text :separator '(#\Newline))
                        for flow = (and (plusp (length (string-trim " " line)))
                                        (ignore-errors (com.inuoe.jzon:parse line)))
                        when (and (hash-table-p flow) (not (gethash "error" flow)))
                          do (setf (gethash "metadata" flow)
                                   (object "namespace" (gethash "namespace" flow)))
                          and collect flow)
                  'vector)))

(defun flows-raw-path (namespace)
  (format nil "/apis/gr8s.io/v1/~@[namespaces/~A/~]flows" namespace))

(defun pod-policy-drops (pod ns flows)
  "POD's recent policy drops among FLOWS, grouped as ((direction peer port protocol
policies) . count) in order of first appearance."
  (let ((name (field pod "metadata" "name")) (groups nil))
    (loop for flow across flows
          when (and (equal ns (gethash "namespace" flow)) (equal name (gethash "pod" flow))
                    (equal "DROPPED" (gethash "verdict" flow)) (equal "policy" (gethash "reason" flow)))
            do (let* ((peer (if (gethash "peerPod" flow)
                                (format nil "~A/~A" (gethash "peerNamespace" flow) (gethash "peerPod" flow))
                                (gethash "peerAddress" flow "an unknown address")))
                      (key (list (gethash "direction" flow "egress") peer
                                 (if (equal "ingress" (gethash "direction" flow))
                                     (gethash "podPort" flow) (gethash "peerPort" flow))
                                 (gethash "protocol" flow)
                                 (coerce (gethash "policies" flow #()) 'list)))
                      (entry (assoc key groups :test #'equal)))
                 (if entry (incf (cdr entry)) (push (cons key 1) groups))))
    (nreverse groups)))

(defparameter +link-local-discovery-ports+ '((5353 . "mDNS") (3702 . "WS-Discovery") (5355 . "LLMNR") (1900 . "SSDP"))
  "UDP ports hosts announce and look for each other on, across a link.")

(defparameter +database-ports+
  '((5432 . "PostgreSQL") (3306 . "MySQL") (6379 . "Redis") (27017 . "MongoDB") (9042 . "Cassandra")
    (1433 . "SQL Server") (1521 . "Oracle") (2379 . "etcd") (5984 . "CouchDB") (9200 . "Elasticsearch"))
  "TCP ports databases listen on. A program that can't reach its database fails, so a drop
on one of them is the first to look at.")

(defun link-local-discovery-p (group)
  "Whether GROUP's drops are a neighbour's link-local discovery chatter -- IPv6 neighbour
discovery, or mDNS, WS-Discovery, LLMNR or SSDP from an fe80:: address -- which a Pod isolated
for ingress drops by design, not a connection anything is waiting on."
  (destructuring-bind ((direction peer port protocol policies) . count) group
    (declare (ignore direction policies count))
    (and (stringp peer) (uiop:string-prefix-p "fe80:" (string-downcase peer))
         (or (equalp protocol "ICMPv6")
             (and (equalp protocol "UDP") (assoc port +link-local-discovery-ports+))))))

(defun link-local-discovery-note (pod ns groups evidence)
  "One advisory note for all of a Pod's dropped link-local discovery GROUPS."
  (let ((kinds (remove-duplicates
                (mapcar (lambda (group)
                          (destructuring-bind ((direction peer port protocol policies) . count) group
                            (declare (ignore direction peer policies count))
                            (or (cdr (assoc port +link-local-discovery-ports+)) protocol)))
                        groups)
                :test #'equal :from-end t)))
    (object "code" "network-policy-drops" "rule" "network-policy-drops" "severity" "advisory"
            "summary" (format nil "Pod ~A: NetworkPolicy dropped ~D link-local discovery packet~:P (~{~A~^, ~}) from ~D ~
neighbour~:P, as an isolated Pod does."
                              (field pod "metadata" "name") (reduce #'+ groups :key #'cdr) kinds
                              (length (remove-duplicates groups :test #'equal :key #'cadar)))
            "nextStep" (format nil "Nothing, unless the Pod relies on link-local discovery. gr8s doctor observe ~
--namespace ~A --pod ~A --verdict dropped shows the drops as they happen."
                               ns (field pod "metadata" "name"))
            "evidence" (vector evidence))))

(defun isolating-policies (pod direction policies)
  "The names of the NetworkPolicies among POLICIES, a list read now, that select POD for
DIRECTION. A policy without policyTypes isolates for ingress, and for egress when it has
egress rules."
  (loop for policy across policies
        for types = (coerce (or (field policy "spec" "policyTypes")
                                (if (field policy "spec" "egress") #("Ingress" "Egress") #("Ingress")))
                            'list)
        when (and (member direction types :test #'string-equal)
                  (selector-matches-p (field policy "spec" "podSelector") (field pod "metadata" "labels")))
          collect (field policy "metadata" "name")))

(defun finished-pod-drops-note (pod ns groups evidence)
  "One advisory note for the drops at a Pod that has finished: nothing waits on it,
but its address still receives traffic, so its network is still in place."
  (object "code" "network-policy-drops" "rule" "network-policy-drops" "severity" "advisory"
          "summary" (format nil "Pod ~A has finished (~A), yet NetworkPolicy dropped ~D packet~:P at its address from ~
~D peer~:P: its network is still in place."
                            (field pod "metadata" "name") (field pod "status" "phase")
                            (reduce #'+ groups :key #'cdr)
                            (length (remove-duplicates groups :test #'equal :key #'cadar)))
          "nextStep" (format nil "Nothing for the Pod itself. Deleting it frees its address: kubectl -n ~A delete pod ~A."
                             ns (field pod "metadata" "name"))
          "evidence" (vector evidence)))

(defun policy-drop-finding (pod ns group evidence &optional (now nil checked))
  "NOW, the policies that isolate POD in the drop's direction as read now, says what a drop
whose own record names none was most likely dropped by."
  (destructuring-bind ((direction peer port protocol policies) . count) group
    (let ((ingress (equal direction "ingress")) (now (and (null policies) now))
          (database (and (equalp protocol "TCP") (cdr (assoc port +database-ports+)))))
      (object "code" "network-policy-drops" "rule" "network-policy-drops" "severity" "warning"
              "weight" (if database 1 0)
              "summary" (format nil "Pod ~A: NetworkPolicy dropped ~D recent ~A ~A ~A~@[ over ~A~]~@[ on port ~D~]~@[ (~A)~].~
~@[~A~]"
                                (field pod "metadata" "name") count
                                (if (> count 1) "connections" "connection") (if ingress "from" "to")
                                peer protocol port database
                                (cond (policies
                                       (format nil " It is isolated by ~{~A~^, ~}, which allow~:[s~;~] none of this."
                                               policies (rest policies)))
                                      (now
                                       (format nil " The drops don't say which policies isolated it; ~{~A~^, ~} ~
isolate~:[s~;~] it now." now (rest now)))))
              "detailHeading" (if (and (null policies) now) "Isolating NetworkPolicies now" "Isolating NetworkPolicies")
              "detail" (cond ((or policies now)
                              (format nil "~{~A/~A~^, ~}" (loop for policy in (or policies now) collect ns collect policy)))
                             (checked
                              "The Pod's isolating policies weren't known when the drop was seen, and none isolates it now.")
                             (t "The Pod's isolating policies weren't known when the drop was seen."))
              "nextStep" (format nil "If this traffic should pass, add an ~:[egress~;ingress~] rule allowing ~A~@[ on port ~D~] ~
to one of these policies, or check that the peer's labels and namespace match an existing rule. ~
gr8s doctor observe --namespace ~A --pod ~A --verdict dropped shows the drops as they happen."
                                 ingress peer port ns (field pod "metadata" "name"))
              "evidence" (vector evidence)))))

(defun pod-drop-findings (pod ns groups id getter)
  "The findings for POD's drop GROUPS: one note for all of them once the Pod has finished,
since nothing waits on it; else one note for its link-local discovery chatter and a finding
for each other kind of drop."
  (let ((discovery (remove-if-not #'link-local-discovery-p groups))
        (others (remove-if #'link-local-discovery-p groups))
        (now nil) (checked nil))
    (when (member (field pod "status" "phase") '("Succeeded" "Failed") :test #'equal)
      (return-from pod-drop-findings (vector (finished-pod-drops-note pod ns groups id))))
    ;; A drop seen before its node learned the policies names none; say which do now.
    (when (find nil others :key (lambda (group) (fifth (car group))))
      (multiple-value-bind (policies state) (funcall getter "NetworkPolicy" ns nil)
        (when (complete-list-p policies state)
          (setf checked t now (field policies "items")))))
    (concatenate 'vector
                 (mapcar (lambda (group)
                           (if checked
                               (policy-drop-finding pod ns group id (isolating-policies pod (first (car group)) now))
                               (policy-drop-finding pod ns group id)))
                         others)
                 (when discovery (list (link-local-discovery-note pod ns discovery id))))))

(defun augment-pod-flows (report pod kind ns getter)
  "Add to a Pod's REPORT what its recent NetworkPolicy drops say; see pod-drop-findings."
  (when (and (equal kind "Pod") (hash-table-p pod)
             (plusp (length (gethash "evidence" report)))
             (equal "present" (field (aref (gethash "evidence" report) 0) "result")))
    (multiple-value-bind (list state observed-at) (funcall getter "Flows" ns nil)
      (when (and (eq state :present) (json-array-p (field list "items")))
        (let ((groups (pod-policy-drops pod ns (field list "items"))))
          (when groups
            (let ((id (format nil "f~D" (1+ (length (gethash "evidence" report))))))
              (setf (gethash "evidence" report)
                    (concatenate 'vector (gethash "evidence" report)
                                 (vector (object "id" id "kind" "Flows" "namespace" ns "name" "*"
                                                 "result" "present" "observedAt" (or observed-at (timestamp)))))
                    (gethash "findings" report)
                    (concatenate 'vector (gethash "findings" report) (pod-drop-findings pod ns groups id getter))
                    (gethash "status" report) "findings"))))))))
