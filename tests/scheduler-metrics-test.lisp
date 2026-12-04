;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify the scheduler's metrics: attempts and their latency by result for the
;;;; default-scheduler profile, algorithm latency for placed Pods, the SLI histogram by
;;;; attempts, and pending Pods by queue, with departed Pods forgotten.

(in-package #:gr8s/tests)

(def-suite scheduler-metrics :in gr8s)
(in-suite scheduler-metrics)

(test scheduling-attempts-render-as-kube-scheduler-does
  (with-temporary-store (store path)
    (values path)
    (let ((metrics (gr8s.controllers::make-scheduler-metrics))
          (pod (create-pod store (parse-pod *valid-pod-json*))))
      (is (null (gr8s.model::pod-node-name pod)))
      ;; Never attempted, it waits in the active queue.
      (is (= 1 (getf (gr8s.controllers::scheduler-pending-pod-counts store :metrics metrics) :active)))
      (gr8s.controllers::note-scheduling-attempt (pod-uid pod) 1000 "unschedulable" 0.002 nil :metrics metrics :now 1003)
      (gr8s.controllers::note-scheduling-attempt (pod-uid pod) 1000 "unschedulable" 0.002 nil :metrics metrics :now 1004)
      (let ((pending (gr8s.controllers::scheduler-pending-pod-counts store :metrics metrics)))
        (is (= 1 (getf pending :unschedulable)))
        (is (= 0 (getf pending :active)))
        (is (= 0 (getf pending :backoff))))
      (gr8s.controllers::note-scheduling-attempt (pod-uid pod) 1000 "scheduled" 0.0015 0.0004 :metrics metrics :now 1005)
      (let ((text (gr8s.controllers::scheduler-metrics-text store :metrics metrics)))
        (is (search (format nil "scheduler_schedule_attempts_total{profile=\"default-scheduler\",result=\"unschedulable\"} 2~%") text))
        (is (search (format nil "scheduler_schedule_attempts_total{profile=\"default-scheduler\",result=\"scheduled\"} 1~%") text))
        (is (search (format nil "scheduler_scheduling_attempt_duration_seconds_bucket{profile=\"default-scheduler\",result=\"scheduled\",le=\"0.001\"} 0~%scheduler_scheduling_attempt_duration_seconds_bucket{profile=\"default-scheduler\",result=\"scheduled\",le=\"0.002\"} 1~%") text))
        (is (search (format nil "scheduler_scheduling_algorithm_duration_seconds_count 1~%") text))
        ;; Three attempts, five seconds after creation.
        (is (search (format nil "scheduler_pod_scheduling_sli_duration_seconds_bucket{attempts=\"3\",le=\"5.12\"} 1~%") text))
        (is (search (format nil "scheduler_pod_scheduling_sli_duration_seconds_bucket{attempts=\"3\",le=\"2.56\"} 0~%") text))
        (is (search "# HELP scheduler_pending_pods [STABLE] Number of pending pods, by the queue type." text))
        (is (search (format nil "scheduler_pending_pods{queue=\"gated\"} 0~%") text)))
      ;; A scheduled Pod's attempts are forgotten.
      (is (zerop (hash-table-count (gr8s.controllers::scheduler-metrics-pods metrics)))))))

(test departed-pods-are-forgotten
  (with-temporary-store (store path)
    (values path)
    (let ((metrics (gr8s.controllers::make-scheduler-metrics)))
      (gr8s.controllers::note-scheduling-attempt "gone" 1000 "unschedulable" 0.001 nil :metrics metrics)
      (gr8s.controllers::scheduler-pending-pod-counts store :metrics metrics)
      (is (zerop (hash-table-count (gr8s.controllers::scheduler-metrics-pods metrics)))))))

;; KEP-1748: kube-scheduler's /metrics/resources reports each unfinished Pod's requests and limits.
(test scheduler-resource-metrics-report-pod-requests-and-limits
  (with-temporary-store (store path)
    (values path)
    (create-pod store (policy-test-pod "sized" :requests '("cpu" "500m" "memory" "64Mi") :limits '("memory" "128Mi")))
    (let ((text (gr8s.controllers::scheduler-resource-metrics-text store)))
      (is (search "# TYPE kube_pod_resource_request gauge" text))
      (is (search "kube_pod_resource_request{namespace=\"team\",node=\"\",pod=\"sized\",priority=\"\",resource=\"cpu\",scheduler=\"default-scheduler\",unit=\"cores\"} 0.5" text))
      (is (search "resource=\"memory\",scheduler=\"default-scheduler\",unit=\"bytes\"} 6.7108864e+07" text))
      (is (search "kube_pod_resource_limit{namespace=\"team\",node=\"\",pod=\"sized\",priority=\"\",resource=\"memory\",scheduler=\"default-scheduler\",unit=\"bytes\"} 1.34217728e+08" text)))))
