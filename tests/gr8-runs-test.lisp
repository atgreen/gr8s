;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0

(in-package #:gr8s/tests)

(in-suite gr8-tenancy)

(defun gr8-runs-test-pod (name &key (cluster t))
  (parse-pod
   (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":~S,\"namespace\":\"gr8-alice\",
      \"labels\":{\"gr8s.io/gr8-command\":\"claude\",\"gr8s.io/gr8-run\":~S~:[~;,\"gr8s.io/gr8-cluster\":\"true\"~]}},
      \"spec\":{\"nodeName\":\"n1\",\"containers\":[{\"name\":\"command\",\"image\":\"registry.k8s.io/pause:3.10\",
        \"resources\":{\"limits\":{\"cpu\":\"2\",\"memory\":\"4Gi\"},\"requests\":{\"cpu\":\"1\",\"memory\":\"1Gi\"}}}]}}"
           name name cluster)))

(test a-gr8-run-gets-a-namespace-of-its-own-until-it-ends
  ;; podster-1prn: a run Pod labelled gr8s.io/gr8-cluster gets run-POD, held to its
  ;; user's rules, Pod Security restricted, a quota of the run's own CPU and memory,
  ;; an agent account whose token only the egress proxy holds, and network policy
  ;; keeping its Pods to the run's allowlist. It goes when the run does.
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.server::gr8-apply-object
     store "namespaces" nil
     (gr8s.server::gr8-user-namespace-object "gr8-alice" "gr8:alice" 1001 '(1001 10)))
    (gr8s.server::gr8-apply-object
     store "clusternetworkpolicies" nil
     (com.inuoe.jzon:parse "{\"apiVersion\":\"policy.networking.k8s.io/v1alpha2\",\"kind\":\"ClusterNetworkPolicy\",
        \"metadata\":{\"name\":\"gr8-claude-abcde\"},
        \"spec\":{\"tier\":\"Admin\",\"priority\":10,
          \"subject\":{\"pods\":{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"gr8-alice\"}},
                                 \"podSelector\":{\"matchLabels\":{\"gr8s.io/gr8-run\":\"gr8-claude-abcde\"}}}},
          \"egress\":[{\"name\":\"gr8-allow\",\"action\":\"Accept\",\"to\":[{\"domainNames\":[\"api.anthropic.com\"]}]}]}}"))
    (create-pod store (gr8-runs-test-pod "gr8-claude-abcde"))
    (create-pod store (gr8-runs-test-pod "gr8-claude-plain" :cluster nil))
    (gr8s.server::reconcile-gr8-run-namespaces store)
    (let* ((namespace (gr8s.resources::get-core-resource store "namespaces" nil "run-gr8-claude-abcde"))
           (metadata (gethash "metadata" namespace)))
      (is (equal "restricted" (gethash "pod-security.kubernetes.io/enforce" (gethash "labels" metadata))))
      (is (equal "gr8:alice" (gethash "gr8s.io/gr8-owner" (gethash "annotations" metadata))))
      (is (equal "1001" (gethash "gr8s.io/gr8-uid" (gethash "annotations" metadata)))))
    (is (null (ignore-errors (gr8s.resources::get-core-resource store "namespaces" nil "run-gr8-claude-plain")))
        "a run that didn't ask got a namespace")
    (let ((hard (gethash "hard" (gethash "spec" (gr8s.resources::get-core-resource
                                                  store "resourcequotas" "run-gr8-claude-abcde" "run")))))
      (is (equal "2" (gethash "limits.cpu" hard)))
      (is (equal "4Gi" (gethash "limits.memory" hard))))
    (dolist (place '(("serviceaccounts" "agent") ("roles" "agent") ("rolebindings" "agent")
                     ("rolebindings" "gr8s:owner") ("limitranges" "run")))
      (finishes (gr8s.resources::get-core-resource store (first place) "run-gr8-claude-abcde" (second place))))
    ;; Its Pods reach each other and what the run may, then nothing.
    (let ((egress (gethash "egress" (gethash "spec" (gr8s.resources::get-core-resource
                                                      store "clusternetworkpolicies" nil "run-gr8-claude-abcde")))))
      (is (equal '("gr8-run-namespace" "gr8-run-allow" "gr8-run-deny")
                 (map 'list (lambda (rule) (gethash "name" rule)) egress)))
      (is (equalp #("api.anthropic.com") (gethash "domainNames" (aref (gethash "to" (aref egress 1)) 0)))))
    (finishes (gr8s.resources::get-core-resource store "clusternetworkpolicies" nil "run-gr8-claude-abcde-sandbox"))
    ;; The token sits in the user's namespace, owned by the run Pod, injected by the
    ;; proxy for the API's name only.
    (let ((secret (gr8s.resources::get-core-resource store "secrets" "gr8-alice" "gr8-claude-abcde-cluster"))
          (profile (gr8s.resources::get-core-resource store "securityprofiles" "gr8-alice" "gr8-claude-abcde-cluster")))
      (is (gethash "token" (gethash "data" secret)))
      (is (equal "Pod" (gethash "kind" (aref (gethash "ownerReferences" (gethash "metadata" secret)) 0))))
      (is (equalp (vector gr8s.network::+gr8-run-api-host+)
                  (gethash "domains" (aref (gethash "match" (aref (gethash "rules" (gethash "spec" profile)) 0)) 0)))))
    ;; Again, nothing changes: the same token is kept.
    (let ((token (gethash "token" (gethash "data" (gr8s.resources::get-core-resource
                                                   store "secrets" "gr8-alice" "gr8-claude-abcde-cluster")))))
      (gr8s.server::reconcile-gr8-run-namespaces store)
      (is (equal token (gethash "token" (gethash "data" (gr8s.resources::get-core-resource
                                                          store "secrets" "gr8-alice" "gr8-claude-abcde-cluster"))))))
    ;; The run ends: its namespace goes, and its cluster-scoped policies.
    (gr8s.store:remove-pod store "gr8-alice" "gr8-claude-abcde")
    (gr8s.server::reconcile-gr8-run-namespaces store)
    (let ((namespace (ignore-errors (gr8s.resources::get-core-resource store "namespaces" nil "run-gr8-claude-abcde"))))
      (is (or (null namespace) (gethash "deletionTimestamp" (gethash "metadata" namespace)))))
    (is (null (ignore-errors (gr8s.resources::get-core-resource store "clusternetworkpolicies" nil "run-gr8-claude-abcde"))))
    (is (null (ignore-errors (gr8s.resources::get-core-resource
                              store "clusternetworkpolicies" nil "run-gr8-claude-abcde-sandbox"))))))

(test pods-in-a-gr8-run-namespace-are-confined
  (let ((labels (make-hash-table :test #'equal)))
    (setf (gethash "run-gr8-claude-abcde" labels)
          (gr8s.network::np-labels "gr8s.io/gr8-run" "gr8-claude-abcde")
          (gethash "default" labels) (gr8s.network::np-labels))
    (is-true (gr8s.network::gr8-run-namespace-pod-p
              (gr8s.network::make-np-pod :name "db" :namespace "run-gr8-claude-abcde") labels))
    (is-false (gr8s.network::gr8-run-namespace-pod-p
               (gr8s.network::make-np-pod :name "web" :namespace "default") labels))))
