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

(let* ((pod (object "metadata" (object "name" "cart-0" "namespace" "shop" "uid" "u1")))
       (drop (lambda (&rest pairs)
               (apply #'object "namespace" "shop" "pod" "cart-0" "verdict" "DROPPED" "reason" "policy"
                      "direction" "egress" "protocol" "TCP" pairs)))
       (flows (vector (funcall drop "peerNamespace" "data" "peerPod" "db-0" "peerPort" 443
                               "policies" #("all-cart" "deny-egress"))
                      (funcall drop "peerNamespace" "data" "peerPod" "db-0" "peerPort" 443
                               "policies" #("all-cart" "deny-egress"))
                      (funcall drop "direction" "ingress" "peerAddress" "192.0.2.7" "podPort" 80
                               "policies" #("all-cart"))
                      ;; Not this Pod's, not a drop, or not a policy's.
                      (funcall drop "pod" "web-0")
                      (object "namespace" "shop" "pod" "cart-0" "verdict" "FORWARDED")
                      (funcall drop "reason" "spoof")))
       (groups (pod-policy-drops pod "shop" flows)))
  (assert (equal '((("egress" "data/db-0" 443 "TCP" ("all-cart" "deny-egress")) . 2)
                   (("ingress" "192.0.2.7" 80 "TCP" ("all-cart")) . 1))
                 groups))
  (let ((finding (policy-drop-finding pod "shop" (first groups) "f9")))
    (assert (equal "network-policy-drops" (gethash "code" finding)))
    (assert (equal "Pod cart-0: NetworkPolicy dropped 2 recent connections to data/db-0 over TCP on port 443. It is isolated by all-cart, deny-egress, which allow none of this."
                   (gethash "summary" finding)))
    (assert (search "add an egress rule allowing data/db-0 on port 443" (gethash "nextStep" finding)))
    (assert (equal "shop/all-cart, shop/deny-egress" (gethash "detail" finding))))
  (let ((summary (gethash "summary" (policy-drop-finding pod "shop" (second groups) "f9"))))
    (assert (search "from 192.0.2.7" summary))
    (assert (search "isolated by all-cart, which allows none of this." summary)))
  ;; A Pod's report gains a finding for each kind of drop, backed by the flows read.
  (let ((report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                        "status" "no-findings")))
    (augment-pod-flows report pod "Pod" "shop"
                       (lambda (kind ns name)
                         (assert (and (equal kind "Flows") (equal ns "shop") (null name)))
                         (values (object "items" flows) :present)))
    (assert (= 2 (length (gethash "findings" report))))
    (assert (equal "findings" (gethash "status" report)))
    (assert (equal "Flows" (field (aref (gethash "evidence" report) 1) "kind"))))
  ;; On a cluster that serves no flows the report is unchanged, and still complete.
  (let ((report (object "evidence" (vector (object "id" "e1" "result" "present")) "findings" #()
                        "status" "no-findings")))
    (augment-pod-flows report pod "Pod" "shop" (lambda (&rest arguments) (declare (ignore arguments)) (values nil :unknown)))
    (assert (zerop (length (gethash "findings" report))))
    (assert (equal "no-findings" (gethash "status" report)))
    (assert (= 1 (length (gethash "evidence" report))))))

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
;; the policies that isolate the Pod in that direction now, or says that none does.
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
                                         (if (equal kind "Flows")
                                             (values (object "items" flows) :present)
                                             (values (object "items" items) :present))))
                    (aref (gethash "findings" report) 0)))))
  (let ((found (funcall finding policies)))
    (assert (search "The drops don't say which policies isolated it; db-ingress, deny-all isolate it now."
                    (gethash "summary" found)))
    (assert (equal "Isolating NetworkPolicies now" (gethash "detailHeading" found)))
    (assert (equal "data/db-ingress, data/deny-all" (gethash "detail" found))))
  (let ((found (funcall finding #())))
    (assert (not (search "isolate it now" (gethash "summary" found))))
    (assert (search "none isolates it now" (gethash "detail" found)))))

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

(format t "Doctor flow evidence checks passed.~%")
