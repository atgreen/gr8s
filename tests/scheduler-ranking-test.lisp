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
