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

;;; What the drops mean is rules/policy.pl. Lisp groups them, reads the policies,
;;; Pods and Namespaces they need, and states all of it as facts.

(defun flow-second (time)
  "A flow's TIME, which has fractions of a second, as an API timestamp to the second."
  (and (stringp time) (>= (length time) 19) (concatenate 'string (subseq time 0 19) "Z")))

(defun pod-policy-drops (pod ns flows)
  "POD's recent policy drops among FLOWS, one group per kind, in order of first appearance:
(key packets sources first last), the key (direction peer port protocol policies), SOURCES the
source ports seen, which tell one connection's retries from several connections."
  (let ((name (field pod "metadata" "name")) (groups nil))
    (loop for flow across flows
          when (and (equal ns (gethash "namespace" flow)) (equal name (gethash "pod" flow))
                    (equal "DROPPED" (gethash "verdict" flow)) (equal "policy" (gethash "reason" flow)))
            do (let* ((ingress (equal "ingress" (gethash "direction" flow)))
                      (peer (if (gethash "peerPod" flow)
                                (format nil "~A/~A" (gethash "peerNamespace" flow) (gethash "peerPod" flow))
                                (gethash "peerAddress" flow "an unknown address")))
                      (key (list (gethash "direction" flow "egress") peer
                                 (if ingress (gethash "podPort" flow) (gethash "peerPort" flow))
                                 (gethash "protocol" flow)
                                 (coerce (gethash "policies" flow #()) 'list)))
                      (source (if ingress (gethash "peerPort" flow) (gethash "podPort" flow)))
                      (time (flow-second (gethash "time" flow)))
                      (group (assoc key groups :test #'equal)))
                 (unless group
                   (setf group (list key 0 nil time time))
                   (push group groups))
                 (incf (second group))
                 (when (integerp source) (pushnew source (third group)))
                 (when (and time (or (null (fourth group)) (string< time (fourth group)))) (setf (fourth group) time))
                 (when (and time (or (null (fifth group)) (string> time (fifth group)))) (setf (fifth group) time))))
    (nreverse groups)))

(defun address-integer (text)
  "TEXT, an IPv4 or IPv6 address, as (bits . integer); NIL when it is neither."
  (handler-case
      (cond ((not (stringp text)) nil)
            ((find #\: text)
             (let* ((halves (let ((at (search "::" text)))
                              (if at (list (subseq text 0 at) (subseq text (+ at 2))) (list text))))
                    (words (mapcar (lambda (half) (remove "" (uiop:split-string half :separator ":") :test #'equal))
                                   halves))
                    (groups (if (second halves)
                                (append (first words)
                                        (make-list (- 8 (length (first words)) (length (second words))) :initial-element "0")
                                        (second words))
                                (first words))))
               (and (= 8 (length groups))
                    (cons 128 (reduce (lambda (sum word) (+ (ash sum 16) (parse-integer word :radix 16))) groups
                                      :initial-value 0)))))
            (t (let ((octets (mapcar #'parse-integer (uiop:split-string text :separator "."))))
                 (and (= 4 (length octets)) (every (lambda (o) (<= 0 o 255)) octets)
                      (cons 32 (reduce (lambda (sum octet) (+ (ash sum 8) octet)) octets :initial-value 0))))))
    (error () nil)))

(defun address-in-cidr-p (address cidr)
  (let* ((slash (and (stringp cidr) (position #\/ cidr)))
         (net (and slash (address-integer (subseq cidr 0 slash))))
         (length (and slash (ignore-errors (parse-integer cidr :start (1+ slash)))))
         (it (address-integer address)))
    (and net it length (= (car net) (car it)) (<= 0 length (car net))
         (= (ash (cdr net) (- length (car net))) (ash (cdr it) (- length (car it)))))))

(defun selector-facts (id selector)
  "SELECTOR, a label selector, as the label_selector/1, requirement/2 and invalid/1 facts of ID."
  (let ((facts (list (list 'label_selector id))))
    (if (not (selector-valid-p selector))
        (push (list 'invalid id) facts)
        (progn
          (when (hash-table-p (field selector "matchLabels"))
            (maphash (lambda (key value) (push (list 'requirement id (vector 'has key value)) facts))
                     (field selector "matchLabels")))
          (loop for expression across (or (field selector "matchExpressions") #())
                for key = (field expression "key")
                for values = (coerce (or (field expression "values") #()) 'list)
                do (push (list 'requirement id
                               (let ((operator (field expression "operator")))
                                 (cond ((equal operator "In") (vector 'in key values))
                                       ((equal operator "NotIn") (vector 'not_in key values))
                                       ((equal operator "Exists") (vector 'exists key))
                                       (t (vector 'absent key)))))
                         facts))))
    facts))

(defun label-facts (who labels)
  (when (hash-table-p labels)
    (loop for key being the hash-keys of labels using (hash-value value)
          when (stringp value) collect (list 'label_of who key value))))

(defun named-port-facts (who pod)
  (loop for container across (or (field pod "spec" "containers") #())
        append (loop for port across (or (field container "ports") #())
                     when (and (stringp (field port "name")) (integerp (field port "containerPort")))
                       collect (list 'named_port who (field port "name") (or (field port "protocol") "TCP")
                                     (field port "containerPort")))))

(defun container-port-facts (pod)
  "The ports POD's containers declare, as container_port(self, Protocol, Number)."
  (loop for container across (or (field pod "spec" "containers") #())
        append (loop for port across (or (field container "ports") #())
                     when (integerp (field port "containerPort"))
                       collect (list 'container_port 'self (or (field port "protocol") "TCP")
                                     (field port "containerPort")))))

(defun policy-facts (policy peers)
  "One NetworkPolicy as facts: what it isolates, whom it selects, and each rule's peers and
ports. PEERS, (term . address), are the drops' peers, for the ipBlocks that hold them."
  (let* ((name (field policy "metadata" "name"))
         (spec (field policy "spec"))
         (types (coerce (or (field spec "policyTypes")
                            (if (field spec "egress") #("Ingress" "Egress") #("Ingress")))
                        'list))
         (facts (list (list 'policy name (mapcar #'string-downcase types))
                      (list 'policy_selects name (format nil "~A/pods" name)))))
    (setf facts (append facts (selector-facts (format nil "~A/pods" name) (or (field spec "podSelector") (object)))))
    (loop for (direction section peers-key) in '(("ingress" "ingress" "from") ("egress" "egress" "to"))
          do (loop for rule across (or (field spec section) #()) for r from 0
                   for id = (format nil "~A/~A/~D" name direction r)
                   for rule-peers = (field rule peers-key)
                   for ports = (field rule "ports")
                   do (push (list 'policy_rule name direction id) facts)
                      (if (or (null rule-peers) (zerop (length rule-peers)))
                          (push (list 'rule_any_peer id) facts)
                          (loop for peer across rule-peers for p from 0
                                for peer-id = (format nil "~A/~D" id p)
                                do (cond ((field peer "ipBlock")
                                          (push (list 'rule_peer id (vector 'block peer-id)) facts)
                                          (loop for (term . address) in peers
                                                when (and (address-in-cidr-p address (field peer "ipBlock" "cidr"))
                                                          (notany (lambda (except) (address-in-cidr-p address except))
                                                                  (or (field peer "ipBlock" "except") #())))
                                                  do (push (list 'in_block term peer-id) facts)))
                                         (t
                                          (let ((pods (if (field peer "podSelector") (format nil "~A/p" peer-id) 'any))
                                                (namespaces (if (field peer "namespaceSelector") (format nil "~A/n" peer-id) 'own)))
                                            (when (stringp pods)
                                              (setf facts (append (selector-facts pods (field peer "podSelector")) facts)))
                                            (when (stringp namespaces)
                                              (setf facts (append (selector-facts namespaces (field peer "namespaceSelector")) facts)))
                                            (push (list 'rule_peer id (vector 'pods pods namespaces)) facts))))))
                      (if (or (null ports) (zerop (length ports)))
                          (push (list 'rule_any_port id) facts)
                          (loop for port across ports
                                for protocol = (or (field port "protocol") "TCP")
                                for number = (field port "port")
                                do (push (cond ((null number) (list 'rule_port id protocol 0 65535))
                                               ((stringp number) (list 'rule_port id protocol (vector 'named number) 0))
                                               (t (list 'rule_port id protocol number
                                                        (if (integerp (field port "endPort")) (field port "endPort") number))))
                                         facts)))))
    facts))

(defun peer-term (peer)
  "A group's PEER, NAMESPACE/NAME or an address, as the term the rules use."
  (let ((slash (position #\/ peer)))
    (if (and slash (not (find #\: peer)) (not (find #\. peer :end slash)))
        (vector 'pod (subseq peer 0 slash) (subseq peer (1+ slash)))
        (vector 'address peer))))

(defun pod-drop-facts (pod ns groups getter)
  "The facts rules/policy.pl needs for POD's drop GROUPS. Reading the policies, the peer Pods
and their Namespaces goes through GETTER; what can't be read is left unsaid."
  (let* ((name (field pod "metadata" "name"))
         (facts (list (list 'own_namespace ns)
                      (list 'observe_command
                            (format nil "gr8s doctor observe --namespace ~A --pod ~A --verdict dropped" ns name))))
         (peers nil)
         ;; Nothing waits on a finished Pod, so what it would have been sent needs no reading.
         (finished (member (field pod "status" "phase") '("Succeeded" "Failed") :test #'equal))
         (getter (if finished (lambda (&rest arguments) (declare (ignore arguments)) (values nil :unknown)) getter)))
    (flet ((fact (&rest fact) (push fact facts)))
      (when finished
        (fact 'pod_finished (field pod "status" "phase")))
      (setf facts (append (label-facts 'self (field pod "metadata" "labels")) (named-port-facts 'self pod)
                          (container-port-facts pod) facts))
      (loop for (key packets sources first last) in groups for g from 0
            for (direction peer port protocol policies) = key
            for term = (peer-term peer)
            do (fact 'drop g direction term (if (integerp port) port 'none) (or protocol "unknown"))
               (fact 'recorded g policies)
               (fact 'drop_count g packets (length sources))
               (fact 'drop_sources g (sort (copy-list sources) #'<))
               (when last
                 (fact 'drop_last g last (or (timestamp-age last) 0))
                 (fact 'drop_first g first)
                 (let ((from (timestamp-age first)) (to (timestamp-age last)))
                   (when (and from to) (fact 'drop_span g (- from to)))))
               (if (eq 'address (svref term 0))
                   (pushnew (cons term peer) peers :test #'equalp)
                   ;; A peer Pod: its labels, its ports, its address and when it started.
                   (multiple-value-bind (other state) (funcall getter "Pod" (svref term 1) (svref term 2))
                     (when (and (eq state :present) (hash-table-p other))
                       (setf facts (append (label-facts term (field other "metadata" "labels"))
                                           (named-port-facts term other) facts))
                       (when (stringp (field other "status" "podIP"))
                         (pushnew (cons term (field other "status" "podIP")) peers :test #'equalp))
                       (let ((started (timestamp-age (field other "status" "startTime")))
                             (dropped (and first (timestamp-age first))))
                         (when (and started dropped (>= (- started dropped) 0))
                           (fact 'peer_started g (- started dropped))))))))
      ;; The labels of each peer's Namespace, which a namespaceSelector tests.
      (dolist (namespace (remove-duplicates (cons ns (loop for (key) in groups
                                                           for term = (peer-term (second key))
                                                           when (eq 'pod (svref term 0)) collect (svref term 1)))
                                            :test #'equal))
        (multiple-value-bind (object state) (funcall getter "Namespace" nil namespace)
          (when (and (eq state :present) (hash-table-p object))
            (setf facts (append (label-facts (vector 'namespace namespace) (field object "metadata" "labels")) facts)))))
      (multiple-value-bind (policies state) (funcall getter "NetworkPolicy" ns nil)
        (when (complete-list-p policies state)
          (fact 'policies_read)
          (loop for policy across (or (field policies "items") #())
                do (setf facts (append (policy-facts policy peers) facts))))))
    facts))

(defun pod-drop-findings (pod ns groups id getter)
  "The findings for POD's drop GROUPS, as rules/policy.pl reads them."
  (let* ((facts (pod-drop-facts pod ns groups getter))
         (name (field pod "metadata" "name"))
         (notes (prove facts '((pod_drops ?code ?details)
                               (drop_explanation ?code ?severity ?summary ?step))
                       '(?code ?details ?severity ?summary ?step)))
         (finished (find "network-policy-drops-finished" notes :key #'first :test #'equal))
         (findings
           (unless finished
             (prove facts '((drop_verdict ?g ?code)
                            (drop_text ?code ?g ?arguments ?then)
                            (drop_explanation ?code ?severity ?summary ?step)
                            (verdict_policies ?code ?g ?policies)
                            (if (weighty ?g) (= ?weight 1) (= ?weight 0)))
                    '(?g ?code ?arguments ?then ?severity ?summary ?step ?policies ?weight)))))
    (flet ((finding (code severity summary step &rest more)
             (apply #'object "code" code "rule" code "severity" severity "summary" summary "nextStep" step
                    "evidence" (vector id) more)))
      (concatenate
       'vector
       (loop for (nil code arguments then severity summary step policies weight)
               in (sort (copy-list findings) #'< :key #'first)
             collect (finding code severity
                              (apply #'format nil summary name arguments)
                              (string-right-trim " " (format nil step then))
                              "weight" weight
                              "detailHeading" (if (equal code "network-policy-drops")
                                                  "Isolating NetworkPolicies" "Admitting NetworkPolicies")
                              "detail" (if policies
                                           (format nil "~{~A/~A~^, ~}" (loop for policy in policies collect ns collect policy))
                                           "None.")))
       (loop for (code details severity summary step) in (if finished (list finished) notes)
             collect (finding code severity
                              (apply #'format nil summary name details)
                              (string-right-trim
                               " " (if finished
                                       (format nil step ns name)
                                       (format nil step (or (first (known-step facts)) ""))))))))))

(defun known-step (facts)
  "The observe step rules/policy.pl gives for these FACTS."
  (prove facts '((observe_step ?step)) '?step))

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
