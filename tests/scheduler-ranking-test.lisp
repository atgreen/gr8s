;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Check the scheduler ranks fitting nodes by what their Pods request, as the
;;;; upstream default scores do (least allocated plus balanced allocation), not by
;;;; how many Pods they hold.

(in-package #:gr8s/tests)
(def-suite scheduler-ranking :in gr8s)
(in-suite scheduler-ranking)

(defun register-sized-nodes (store &rest nodes)
  "Register NODES, each (NAME CPU MEMORY), as ready workers with that allocatable."
  (loop for (name cpu memory) in nodes for index from 0
        do (gr8s.controllers::register-node
            store (gr8s.model::make-node-record
                   :id (format nil "id-~A" name) :name name :pod-cidr (format nil "10.89.~D.0/24" index)
                   :capacity (gr8s.resources::core-object "cpu" cpu "memory" memory "pods" "110")))
           (gr8s.controllers::mark-node-ready store name (get-universal-time))))

(defun ranked-pod (store name &key requests node)
  (create-pod store (policy-test-pod name :requests requests :spec-fields (when node (list "nodeName" node)))))

(defun ranked-placement (store name &rest arguments)
  (let ((node (gr8s.controllers::schedule-pod store (apply #'ranked-pod store name arguments))))
    (and node (gr8s.model::node-record-name node))))

(test the-node-with-the-most-left-wins-not-the-one-with-fewest-pods
  (with-temporary-store (store path)
    (values path)
    (register-sized-nodes store '("busy" "4" "8Gi") '("idle" "4" "8Gi"))
    ;; busy: two Pods using most of it; idle: three Pods asking for little.
    (ranked-pod store "heavy-1" :node "busy" :requests '("cpu" "1500m" "memory" "3Gi"))
    (ranked-pod store "heavy-2" :node "busy" :requests '("cpu" "1500m" "memory" "3Gi"))
    (dotimes (i 3) (ranked-pod store (format nil "light-~D" i) :node "idle" :requests '("cpu" "50m" "memory" "64Mi")))
    (is (equal "idle" (ranked-placement store "new" :requests '("cpu" "500m" "memory" "1Gi"))))))

(test a-bigger-node-takes-more-before-it-ranks-below-a-smaller-one
  (with-temporary-store (store path)
    (values path)
    (register-sized-nodes store '("small" "2" "4Gi") '("large" "16" "64Gi"))
    (ranked-pod store "a" :node "large" :requests '("cpu" "2" "memory" "8Gi"))
    ;; large is an eighth used, small empty but small: what's left, as a share, ranks.
    (is (equal "large" (ranked-placement store "new" :requests '("cpu" "1" "memory" "2Gi"))))))

(test pods-without-requests-still-count
  (with-temporary-store (store path)
    (values path)
    (register-sized-nodes store '("crowded" "2" "4Gi") '("empty" "2" "4Gi"))
    (dotimes (i 5) (ranked-pod store (format nil "besteffort-~D" i) :node "crowded"))
    (is (equal "empty" (ranked-placement store "new")))
    ;; Five best-effort Pods count as 500m and 1000Mi of a 2-CPU, 4Gi node.
    (let ((pod (ranked-pod store "probe"))
          (score (lambda (name pod) (gr8s.store::with-store-lock (store)
                                      (gr8s.resources::node-resource-score-unlocked
                                       store pod (gr8s.controllers::get-node-unlocked store name))))))
      (is (< (funcall score "crowded" pod) (funcall score "empty" pod))))))

(test cpu-and-memory-used-evenly-ranks-above-lopsided
  (with-temporary-store (store path)
    (values path)
    (register-sized-nodes store '("lopsided" "4" "8Gi") '("even" "4" "8Gi"))
    (ranked-pod store "cpu-hog" :node "lopsided" :requests '("cpu" "2" "memory" "64Mi"))
    (ranked-pod store "both" :node "even" :requests '("cpu" "1" "memory" "2Gi"))
    ;; Equal least-allocated; the even node is balanced, so it wins.
    (is (equal "even" (ranked-placement store "new" :requests '("cpu" "1" "memory" "2Gi"))))))

;;; gr8s reserves what it uses itself (podster-7wx4).

(test gr8s-own-cpu-is-averaged-and-reserved-with-headroom
  (let* ((u0 (gr8s.kubelet::make-self-usage))
         ;; First sample: nothing to average yet.
         (u1 (gr8s.kubelet::self-usage-sample u0 100 1000))
         ;; 1.5 cores for 60 s.
         (u2 (gr8s.kubelet::self-usage-sample u1 190 1060)))
    (is (null (gr8s.kubelet::self-usage-cores u1)))
    (is (= 3/2 (gr8s.kubelet::self-usage-cores u2)) "the first rate is taken as it is")
    ;; Then idle for 60 s: the average falls, but only part way over a 5-minute window.
    (let ((cores (gr8s.kubelet::self-usage-cores (gr8s.kubelet::self-usage-sample u2 190 1120))))
      (is (< 1 cores 3/2) "recent samples weigh more, older ones still count (~,2F)" cores))
    ;; Reserved: 1.5 * 1.25 = 1.875, up to 1.9 cores; memory up to 64Mi.
    (let ((reserved (gr8s.kubelet::self-usage-reserve u2 (* 300 1024 1024))))
      (is (= 19/10 (gr8s.kubelet::self-usage-reserved-cpu reserved)))
      (is (= (* 320 1024 1024) (gr8s.kubelet::self-usage-reserved-memory reserved)))
      (is (equal "2100m" (gr8s.kubelet::cpu-quantity-string (- 4 19/10))) "a 4-core node less 1.9: millicores")
      (is (equal "2" (gr8s.kubelet::cpu-quantity-string 2))))))

(test gr8s-own-reservation-changes-only-when-it-moves-enough
  (let ((u (gr8s.kubelet::make-self-usage :cores 1 :reserved-cpu 13/10 :reserved-memory (* 512 1024 1024))))
    ;; 1.25 cores rounds to 1.3: unchanged; 600Mi is within 256Mi of 512Mi: unchanged.
    (let ((next (gr8s.kubelet::self-usage-reserve u (* 600 1024 1024))))
      (is (= 13/10 (gr8s.kubelet::self-usage-reserved-cpu next)))
      (is (= (* 512 1024 1024) (gr8s.kubelet::self-usage-reserved-memory next))))
    ;; 2 cores average: 2.5 reserved, a move of 1.2: changed.
    (let ((next (gr8s.kubelet::self-usage-reserve (gr8s.kubelet::make-self-usage :cores 2 :reserved-cpu 13/10) 0)))
      (is (= 5/2 (gr8s.kubelet::self-usage-reserved-cpu next))))))

(test gr8s-reads-its-own-usage
  (let ((cpu (gr8s.kubelet::process-cpu-seconds))
        (resident (gr8s.kubelet::process-resident-bytes)))
    (is (and (rationalp cpu) (plusp cpu)) "CPU seconds used so far (~A)" cpu)
    (is (> resident (* 16 1024 1024)) "resident memory (~D)" resident)))
