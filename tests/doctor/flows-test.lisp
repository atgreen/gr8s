;;;; SPDX-License-Identifier: MIT
;;;; Recent NetworkPolicy drops as diagnosis evidence (podster-e9a.4).
(require :asdf)
(load (merge-pathnames "load.lisp" *load-truename*))
(in-package #:gr8s-diagnose)

(defun flow-line (&rest pairs) (com.inuoe.jzon:stringify (apply #'object pairs)))

;; The API's lines become a list whose items carry their Pod's namespace; a node's
;; error line and blank lines are not flows.
(let* ((text (format nil "~A~%~%~A~%~A~%"
                     (flow-line "namespace" "shop" "pod" "cart-0" "verdict" "DROPPED")
                     (flow-line "node" "n2" "error" "no collector")
                     (flow-line "namespace" "data" "pod" "db-0" "verdict" "FORWARDED")))
       (items (field (flows-list-from-text text) "items")))
  (assert (= 2 (length items)))
  (assert (equal "shop" (field (aref items 0) "metadata" "namespace"))))

(assert (equal "/apis/gr8s.io/v1/namespaces/shop/flows" (flows-raw-path "shop")))
(assert (equal "/apis/gr8s.io/v1/flows" (flows-raw-path nil)))

(defun read-nothing (&rest arguments) (declare (ignore arguments)) (values nil :unknown))

(let* ((pod (object "metadata" (object "name" "cart-0" "namespace" "shop" "uid" "u1")))
       (drop (lambda (&rest pairs)
               (apply #'object "namespace" "shop" "pod" "cart-0" "verdict" "DROPPED" "reason" "policy"
                      "direction" "egress" "protocol" "TCP" pairs)))
       (flows (vector (funcall drop "peerNamespace" "data" "peerPod" "db-0" "peerPort" 443 "podPort" 40001
                               "policies" #("all-cart" "deny-egress") "time" "2026-12-26T15:00:31.372860Z")
                      (funcall drop "peerNamespace" "data" "peerPod" "db-0" "peerPort" 443 "podPort" 40001
                               "policies" #("all-cart" "deny-egress") "time" "2026-12-26T15:00:33.001Z")
                      (funcall drop "direction" "ingress" "peerAddress" "192.0.2.7" "podPort" 80 "peerPort" 5000
                               "policies" #("all-cart"))
                      ;; Not this Pod's, not a drop, or not a policy's.
                      (funcall drop "pod" "web-0")
                      (object "namespace" "shop" "pod" "cart-0" "verdict" "FORWARDED")
                      (funcall drop "reason" "spoof")))
       (groups (pod-policy-drops pod "shop" flows)))
  ;; One connection's retries share a source port; the times are to the second.
  (assert (equal '((("egress" "data/db-0" 443 "TCP" ("all-cart" "deny-egress")) 2 (40001)
                    "2026-12-26T15:00:31Z" "2026-12-26T15:00:33Z")
                   (("ingress" "192.0.2.7" 80 "TCP" ("all-cart")) 1 (5000) nil nil))
                 groups))
  ;; Without the policies read, the doctor names who isolated the Pod and claims no more.
  (let ((findings (pod-drop-findings pod "shop" groups "f9" #'read-nothing)))
    (assert (= 2 (length findings)))
    (let ((finding (aref findings 0)))
      (assert (equal "network-policy-drops" (gethash "code" finding)))
      (assert (equal (concatenate 'string "Pod cart-0: NetworkPolicy dropped 1 connection (2 packets) to data/db-0 over TCP "
                                  "on port 443 at 2026-12-26T15:00:31Z, over 2 s. It is isolated by all-cart, deny-egress.")
                     (gethash "summary" finding)))
      (assert (search "add a rule allowing it" (gethash "nextStep" finding)))
      (assert (equal "shop/all-cart, shop/deny-egress" (gethash "detail" finding))))
    (assert (search "1 connection from 192.0.2.7 over TCP on port 80 recently. It is isolated by all-cart."
                    (gethash "summary" (aref findings 1)))))
  ;; A Pod's report gains a finding for each kind of drop, backed by the flows read.
  (let ((report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                        "status" "no-findings")))
    (augment-pod-flows report pod "Pod" "shop"
                       (lambda (kind ns name)
                         (if (equal kind "Flows")
                             (progn (assert (and (equal ns "shop") (null name)))
                                    (values (object "items" flows) :present))
                             (values nil :unknown))))
    (assert (= 2 (length (gethash "findings" report))))
    (assert (equal "findings" (gethash "status" report)))
    (assert (equal "Flows" (field (aref (gethash "evidence" report) 1) "kind"))))
  ;; On a cluster that serves no flows the report is unchanged, and still complete.
  (let ((report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                        "status" "no-findings")))
    (augment-pod-flows report pod "Pod" "shop" #'read-nothing)
    (assert (zerop (length (gethash "findings" report))))
    (assert (equal "no-findings" (gethash "status" report)))
    (assert (= 1 (length (gethash "evidence" report))))))

;; What the policies admit is the rules' to decide, from the policies, Pods and Namespaces
;; as they are now (podster-omyn). cave-pg admits cave Pods of instance cave on 5432.
(let* ((pg (object "metadata" (object "name" "cave-pg-0" "namespace" "cave"
                                      "labels" (object "component" "pg" "instance" "cave"))
                   "status" (object "phase" "Running")
                   "spec" (object "containers" (vector (object "ports" (vector (object "name" "pg" "containerPort" 5432)))))))
       (peer (lambda (name started &rest labels)
               (object "metadata" (object "name" name "namespace" "cave" "labels" (apply #'object labels))
                       "status" (object "phase" "Running" "startTime" started "podIP" "10.80.32.32"))))
       (pods (list (funcall peer "cave-0" "2026-12-26T15:00:29Z" "component" "cave" "instance" "cave")
                   (funcall peer "old-0" "2026-12-20T10:00:00Z" "component" "runner" "instance" "cave")
                   (funcall peer "other-0" "2026-12-26T15:00:29Z" "component" "cave" "instance" "other")))
       (policy (lambda (&rest ingress)
                 (object "metadata" (object "name" "cave-pg")
                         "spec" (object "podSelector" (object "matchLabels" (object "component" "pg"))
                                        "policyTypes" #("Ingress") "ingress" (coerce ingress 'vector)))))
       (from-cave (lambda (port)
                    (object "from" (vector (object "podSelector"
                                                   (object "matchLabels" (object "instance" "cave")
                                                           "matchExpressions"
                                                           (vector (object "key" "component" "operator" "In"
                                                                           "values" #("cave" "runner"))))))
                            "ports" (vector (object "port" port)))))
       (findings
         (lambda (policies &rest flows)
           (pod-drop-findings
            pg "cave"
            (pod-policy-drops pg "cave"
                              (map 'vector (lambda (flow)
                                             (destructuring-bind (peer source time &rest pairs) flow
                                               (apply #'object "namespace" "cave" "pod" "cave-pg-0" "verdict" "DROPPED"
                                                      "reason" "policy" "direction" "ingress" "protocol" "TCP"
                                                      "podPort" 5432 "peerPort" source "time" time
                                                      "peerNamespace" "cave" "peerPod" peer "policies" #("cave-pg")
                                                      pairs)))
                                   flows))
            "f1"
            (lambda (kind ns name)
              (cond ((equal kind "Pod")
                     (let ((found (find name pods :test #'equal :key (lambda (p) (field p "metadata" "name")))))
                       (if found (values found :present) (values nil :absent))))
                    ((equal kind "Namespace")
                     (values (object "metadata" (object "name" name "labels" (object "kubernetes.io/metadata.name" name)))
                             :present))
                    ((equal kind "NetworkPolicy")
                     (assert (equal ns "cave"))
                     (values (object "items" (coerce policies 'vector)) :present)))))))
       (codes (lambda (found) (map 'list (lambda (f) (gethash "code" f)) found))))
  ;; Seconds after the peer started, admitted now: the node had not learned its address.
  (let ((found (funcall findings (list (funcall policy (funcall from-cave 5432)))
                        '("cave-0" 43334 "2026-12-26T15:00:31.3Z") '("cave-0" 43334 "2026-12-26T15:00:34.3Z"))))
    (assert (equal '("network-policy-drops-new-peer") (funcall codes found)))
    (assert (equal "past" (gethash "severity" (aref found 0))))
    (assert (search "dropped 1 connection (2 packets) from cave/cave-0 over TCP on port 5432 (PostgreSQL)"
                    (gethash "summary" (aref found 0))))
    (assert (search "2 s after cave/cave-0 started and before the node had learned its address; cave-pg admits it now."
                    (gethash "summary" (aref found 0))))
    (assert (equal "Admitting NetworkPolicies" (gethash "detailHeading" (aref found 0))))
    (assert (equal "cave/cave-pg" (gethash "detail" (aref found 0)))))
  ;; A named port is the destination Pod's.
  (assert (equal '("network-policy-drops-new-peer")
                 (funcall codes (funcall findings (list (funcall policy (funcall from-cave "pg")))
                                         '("cave-0" 43334 "2026-12-26T15:00:31.3Z")))))
  ;; Labels the policy doesn't admit, the wrong port, a Pod that is gone: the policy at work.
  (dolist (case (list (list (funcall from-cave 5432) "other-0")
                      (list (funcall from-cave 5433) "cave-0")
                      (list (funcall from-cave 5432) "gone-0")))
    (let ((found (funcall findings (list (funcall policy (first case)))
                          (list (second case) 1 "2026-12-26T15:00:31.3Z"))))
      (assert (equal '("network-policy-drops") (funcall codes found)))
      (assert (search "It is isolated by cave-pg, which allows none of this." (gethash "summary" (aref found 0))))))
  ;; Admitted now, from a peer that has run for days, while the drops go on: the node's
  ;; dataplane disagrees with the policy. Long stopped: the policy changed since.
  (let ((found (funcall findings (list (funcall policy (funcall from-cave 5432)))
                        (list "old-0" 1 (concatenate 'string (subseq (timestamp) 0 19) ".5Z")))))
    (assert (equal '("network-policy-drops-contradict") (funcall codes found)))
    (assert (search "yet cave-pg admits it now" (gethash "summary" (aref found 0)))))
  (assert (equal '("network-policy-drops-stopped")
                 (funcall codes (funcall findings (list (funcall policy (funcall from-cave 5432)))
                                         '("old-0" 1 "2026-12-21T15:00:31.3Z")))))
  ;; The policy the node named is gone.
  (let ((found (funcall findings nil '("other-0" 1 "2026-12-26T15:00:31.3Z"))))
    (assert (equal '("network-policy-drops-policy-gone") (funcall codes found)))
    (assert (search "and cave-pg, which dropped it, no longer exists." (gethash "summary" (aref found 0)))))
  ;; A namespaceSelector tests the peer's Namespace; an ipBlock its address.
  (flet ((admits (rule)
           (equal '("network-policy-drops-new-peer")
                  (funcall codes (funcall findings (list (funcall policy rule)) '("cave-0" 1 "2026-12-26T15:00:31.3Z"))))))
    (assert (admits (object "from" (vector (object "namespaceSelector"
                                                   (object "matchLabels" (object "kubernetes.io/metadata.name" "cave")))))))
    (assert (not (admits (object "from" (vector (object "namespaceSelector"
                                                        (object "matchLabels" (object "kubernetes.io/metadata.name" "web"))))))))
    (assert (admits (object "from" (vector (object "ipBlock" (object "cidr" "10.80.0.0/16"))))))
    (assert (not (admits (object "from" (vector (object "ipBlock" (object "cidr" "10.80.0.0/16" "except" #("10.80.32.0/24"))))))))
    (assert (admits (object "ports" (vector (object "port" 5000 "endPort" 6000)))))
    (assert (not (admits (object "ports" (vector (object "port" 5432 "protocol" "UDP"))))))
    ;; An empty rule admits everything; a policy with no rules admits nothing.
    (assert (admits (object)))
    (assert (equal '("network-policy-drops")
                   (funcall codes (funcall findings (list (funcall policy)) '("cave-0" 1 "2026-12-26T15:00:31.3Z")))))))

(assert (address-in-cidr-p "fe80:0:0:0:29:bff:fed9:cd67" "fe80::/10"))
(assert (not (address-in-cidr-p "10.1.2.3" "fe80::/10")))
(assert (address-in-cidr-p "10.1.2.3" "10.1.0.0/16"))

;; A neighbour's link-local discovery chatter is one advisory note per Pod, not a finding
;; per neighbour and port, and never advice to allow a link-local address.
(let* ((pod (object "metadata" (object "name" "cave-0" "namespace" "cave" "uid" "u2")))
       (drop (lambda (&rest pairs)
               (apply #'object "namespace" "cave" "pod" "cave-0" "verdict" "DROPPED" "reason" "policy"
                      "direction" "ingress" "policies" #("cave") pairs)))
       (flows (vector (funcall drop "peerAddress" "fe80::e5:18ff:feb8:f025" "protocol" "UDP" "podPort" 5353)
                      (funcall drop "peerAddress" "fe80::e5:18ff:feb8:f025" "protocol" "UDP" "podPort" 3702)
                      (funcall drop "peerAddress" "fe80::ea:48ff:fe9f:253" "protocol" "UDP" "podPort" 5353)
                      (funcall drop "peerAddress" "fe80::29:bff:fed9:cd67" "protocol" "ICMPv6")
                      ;; A link-local peer on any other port, and a Pod peer, are still findings.
                      (funcall drop "peerAddress" "fe80::1" "protocol" "TCP" "podPort" 22)
                      (funcall drop "peerNamespace" "cave" "peerPod" "web-0" "protocol" "TCP" "podPort" 5432)))
       (report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                       "status" "no-findings")))
  (augment-pod-flows report pod "Pod" "cave" (lambda (&rest arguments) (declare (ignore arguments))
                                               (values (object "items" flows) :present)))
  (let* ((findings (coerce (gethash "findings" report) 'list))
         (notes (remove "advisory" findings :test-not #'equal :key (lambda (f) (gethash "severity" f))))
         (warnings (remove "advisory" findings :test #'equal :key (lambda (f) (gethash "severity" f)))))
    (assert (= 1 (length notes)))
    (assert (equal "Pod cave-0: NetworkPolicy dropped 4 link-local discovery packets (mDNS, WS-Discovery, ICMPv6) from 3 neighbours, as an isolated Pod does."
                   (gethash "summary" (first notes))))
    (assert (not (search "allowing fe80" (gethash "nextStep" (first notes)))))
    (assert (= 2 (length warnings)))
    (assert (some (lambda (f) (search "from cave/web-0 over TCP on port 5432" (gethash "summary" f))) warnings))
    (assert (some (lambda (f) (search "from fe80::1 over TCP on port 22" (gethash "summary" f))) warnings))))

;; A drop recorded before its node knew the Pod's policies names none; the report names
;; the policies that isolate the Pod in that direction now. When none does, the traffic
;; would pass now.
(let* ((pod (object "metadata" (object "name" "db-0" "namespace" "data" "uid" "u3" "labels" (object "app" "db"))))
       (flows (vector (object "namespace" "data" "pod" "db-0" "verdict" "DROPPED" "reason" "policy"
                              "direction" "ingress" "protocol" "TCP" "podPort" 5432
                              "peerNamespace" "web" "peerPod" "web-0")))
       (policy (lambda (name selector &rest spec)
                 (object "metadata" (object "name" name "namespace" "data")
                         "spec" (apply #'object "podSelector" selector spec))))
       (policies (vector (funcall policy "db-ingress" (object "matchLabels" (object "app" "db")))
                         (funcall policy "deny-all" (object))
                         (funcall policy "cache-only" (object "matchLabels" (object "app" "cache")))
                         (funcall policy "egress-only" (object) "policyTypes" #("Egress"))))
       (finding (lambda (items)
                  (let ((report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                                        "status" "no-findings")))
                    (augment-pod-flows report pod "Pod" "data"
                                       (lambda (kind ns name)
                                         (declare (ignore ns name))
                                         (cond ((equal kind "Flows") (values (object "items" flows) :present))
                                               ((equal kind "NetworkPolicy") (values (object "items" items) :present))
                                               (t (values nil :absent)))))
                    (aref (gethash "findings" report) 0)))))
  (let ((found (funcall finding policies)))
    (assert (search "It is isolated by db-ingress, deny-all, which allow none of this." (gethash "summary" found)))
    (assert (equal "Isolating NetworkPolicies" (gethash "detailHeading" found)))
    (assert (equal "data/db-ingress, data/deny-all" (gethash "detail" found))))
  (let ((found (funcall finding #())))
    (assert (equal "network-policy-drops-contradict" (gethash "code" found)))
    (assert (search "no NetworkPolicy isolates the Pod that way now" (gethash "summary" found)))))

;; Nothing waits on a Pod that has finished: what is dropped at its address is one note,
;; whatever the port, and says that its network is still in place.
(let* ((pod (object "metadata" (object "name" "build-x" "namespace" "ci" "uid" "u4") "status" (object "phase" "Failed")))
       (drop (lambda (&rest pairs)
               (apply #'object "namespace" "ci" "pod" "build-x" "verdict" "DROPPED" "reason" "policy"
                      "direction" "ingress" "policies" #("ci") pairs)))
       (findings (pod-drop-findings pod "ci"
                                    (pod-policy-drops pod "ci"
                                                      (vector (funcall drop "peerAddress" "fe80::1" "protocol" "UDP" "podPort" 5353)
                                                              (funcall drop "peerNamespace" "ci" "peerPod" "web-0"
                                                                       "protocol" "TCP" "podPort" 5432)))
                                    "f2" (lambda (&rest arguments) (error "No read is needed: ~S" arguments)))))
  (assert (= 1 (length findings)))
  (assert (equal "advisory" (gethash "severity" (aref findings 0))))
  (assert (equal "Pod build-x has finished (Failed), yet NetworkPolicy dropped 2 packets at its address from 2 peers: its network is still in place."
                 (gethash "summary" (aref findings 0))))
  (assert (search "kubectl -n ci delete pod build-x" (gethash "nextStep" (aref findings 0)))))

;; Packets to an ephemeral port, all from one service port, answer connections the Pod
;; opened. A NetworkPolicy lets replies through, so these say the node lost track of the
;; connections: one note for each peer's service port, however many connections, and
;; history once they stop. A port a container declares is no reply's.
(let* ((pod (object "metadata" (object "name" "multigr8-0" "namespace" "m8"
                                      "labels" (object "app" "multigr8"))
                    "status" (object "phase" "Running")
                    "spec" (object "containers" (vector (object "ports" (vector (object "containerPort" 40000)))))))
       (policy (object "metadata" (object "name" "m8-ingress")
                       "spec" (object "podSelector" (object "matchLabels" (object "app" "multigr8"))
                                      "policyTypes" #("Ingress")
                                      "ingress" (vector (object "ports" (vector (object "port" 8080)))))))
       (drop (lambda (time pod-port peer-port &optional (peer "10.77.77.20"))
               (object "namespace" "m8" "pod" "multigr8-0" "verdict" "DROPPED" "reason" "policy"
                       "direction" "ingress" "protocol" "TCP" "peerAddress" peer
                       "podPort" pod-port "peerPort" peer-port "policies" #("m8-ingress") "time" time)))
       (findings
         (lambda (&rest flows)
           (pod-drop-findings pod "m8" (pod-policy-drops pod "m8" (coerce flows 'vector)) "f3"
                              (lambda (kind ns name)
                                (declare (ignore ns name))
                                (cond ((equal kind "NetworkPolicy") (values (object "items" (vector policy)) :present))
                                      ((equal kind "Namespace")
                                       (values (object "metadata" (object "labels" (object))) :present))
                                      (t (values nil :absent)))))))
       (now (timestamp)))
  (let ((found (funcall findings (funcall drop now 56024 6443) (funcall drop now 51658 6443)
                        (funcall drop now 59318 6443) (funcall drop now 59318 6443)
                        ;; Real traffic beside them, and a declared port.
                        (funcall drop now 9090 45000 "10.1.1.1") (funcall drop now 40000 6443))))
    (assert (equal '("network-policy-drops" "network-policy-drops" "network-policy-drops-replies")
                   (sort (map 'list (lambda (f) (gethash "code" f)) found) #'string<)))
    (let ((note (find "network-policy-drops-replies" found :key (lambda (f) (gethash "code" f)) :test #'equal)))
      (assert (equal "warning" (gethash "severity" note)))
      (assert (search (format nil "the node dropped 4 packets from 10.77.77.20 TCP port 6443 (the Kubernetes API), ~
                                   answering 3 connections the Pod opened, at ~A. A NetworkPolicy lets every reply through"
                              now)
                      (gethash "summary" note)))
      (assert (search "fault in gr8s, not in the policies" (gethash "nextStep" note)))))
  (let ((found (funcall findings (funcall drop "2026-12-26T11:24:51.86Z" 56024 6443)
                        (funcall drop "2026-12-26T11:24:51.88Z" 51658 6443))))
    (assert (= 1 (length found)))
    (assert (equal "network-policy-drops-replies-stopped" (gethash "code" (aref found 0))))
    (assert (equal "past" (gethash "severity" (aref found 0))))))

(format t "Doctor flow evidence checks passed.~%")
