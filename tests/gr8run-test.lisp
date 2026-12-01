;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Prove the Gr8Run resource's validation (multigr8-1uy.1): a run declared to
;;;; gr8s, as gr8 or multigr8 creates it, in gr8's policy format, holding no secret.
;;;; What runs on the host around a laptop run (run.before/after, the desktop) and
;;;; where gr8 reads a credential's value there (from:) have no place in it.

(in-package #:gr8s/tests)
(def-suite gr8run :in gr8s)
(in-suite gr8run)

(defun gr8run-object (policy &key (pod "\"s-x\"") (command "\"claude\""))
  (com.inuoe.jzon:parse
   (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",
                 \"metadata\":{\"name\":\"s-x\",\"namespace\":\"agents\"},
                 \"spec\":{\"pod\":~A,\"command\":~A,\"policy\":~A}}" pod command policy)))

(defun normalize-gr8run (policy &rest keys)
  (gr8s.resources::normalize-core-resource "gr8runs" (apply #'gr8run-object policy keys) "agents" "s-x" nil))

(test gr8run-is-stored
  (let ((stored (normalize-gr8run
                 "{\"hosts\":[\"api.anthropic.com\",\"*.github.com\"],\"refuse\":[\"evil.example\"],
                   \"hide\":[\".env\"],
                   \"home\":{\"readWrite\":[\".claude\"],\"placeholders\":[\".claude/.credentials.json\"]},
                   \"env\":{\"CI\":\"1\"},
                   \"egress\":{\"tls\":\"Terminate\"},
                   \"credentials\":[
                     {\"secretRef\":{\"name\":\"anthropic\",\"key\":\"token\"},\"hosts\":[\"api.anthropic.com\"],
                      \"header\":\"x-api-key\",\"template\":\"{{ .Token }}\",\"env\":\"ANTHROPIC_API_KEY\",
                      \"prefix\":\"sk_\",\"ttl\":\"30m\",\"paths\":[\"/v1/\",\"=/health\"],\"methods\":[\"POST\"]},
                     {\"kind\":\"sshKey\",\"secretRef\":{\"name\":\"deploy-key\"},
                      \"knownHostsSecretRef\":{\"name\":\"known-hosts\"},\"hosts\":[\"github.com\"],\"ports\":[22]},
                     {\"kind\":\"signingKey\",\"secretRef\":{\"name\":\"signing\"},\"namespaces\":[\"git\"]}]}")))
    (is (equal "Gr8Run" (gethash "kind" stored)))
    (is (equal "agents" (gethash "namespace" (gethash "metadata" stored))))))

(test gr8run-holds-no-secret-and-nothing-for-the-host
  (dolist (bad '(;; Where gr8 reads a value on a laptop; a Gr8Run names a Secret instead.
                 "{\"credentials\":[{\"from\":\"env:TOKEN\",\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"keyFrom\":\"file:k\",\"kind\":\"clientCertificate\",\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{},\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"Bad_Name\"},\"hosts\":[\"x.example\"]}]}"
                 ;; What runs on the host around a laptop run.
                 "{\"run\":{\"before\":\"make\"}}"
                 "{\"desktop\":{\"display\":true}}"
                 "{\"resources\":{\"cpu\":\"2\"}}"
                 "{\"novel\":1}"))
    (signals gr8s.model:kubernetes-error (normalize-gr8run bad))))

(test gr8run-refuses-what-gr8-would-not-run
  (dolist (bad '("{\"hosts\":[\"https://x.example\"]}"
                 "{\"hosts\":\"x.example\"}"
                 "{\"refuse\":[\"x example\"]}"
                 "{\"home\":{\"readWrite\":[\"/etc\"]}}"
                 "{\"env\":{\"1X\":\"y\"}}"
                 "{\"egress\":{\"tls\":\"Sometimes\"}}"
                 "{\"hide\":[\"/etc/passwd\"]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"}}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"header\":\"bad header\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"template\":\"Bearer\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"env\":\"1X\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"prefix\":\"a-b\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"ttl\":\"soon\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"methods\":[\"post\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"kind\":\"password\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"kind\":\"sshKey\",\"ports\":[0]}]}"))
    (signals gr8s.model:kubernetes-error (normalize-gr8run bad))))

(test gr8run-names-its-pod-and-command
  (finishes (normalize-gr8run "{}"))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :pod "null"))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :pod "\"Not_A_Pod\""))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :command "\"/usr/bin/claude\""))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :command "\"\"")))

(test gr8run-errors-name-the-field
  (handler-case (progn (normalize-gr8run "{\"credentials\":[{\"from\":\"env:T\",\"hosts\":[\"x.example\"]}]}")
                       (fail "accepted from:"))
    (gr8s.model:kubernetes-error (e)
      (is (search "spec.policy.credentials[0]" (gr8s.model:kubernetes-error-message e)))
      (is (search "secretRef" (gr8s.model:kubernetes-error-message e)))))
  (handler-case (progn (normalize-gr8run "{\"home\":{\"readWrite\":[\"/etc\"]}}") (fail "accepted /etc"))
    (gr8s.model:kubernetes-error (e)
      (is (search "Gr8Run spec.policy" (gr8s.model:kubernetes-error-message e))))))

;;; What gr8s builds from a Gr8Run (multigr8-1uy.2): the objects gr8's client
;;; builds for the same policy (internal/client allow.go and runpolicy.go in
;;; github.com/atgreen/gr8), named for the run and gone with it.

(defun gr8run-store-get (store resource name)
  (ignore-errors (gr8s.resources::get-core-resource store resource nil name)))

(test gr8run-builds-what-gr8-builds-and-takes-it-away
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.resources::create-core-resource
     store "namespaces" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"agents\"}}") nil)
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"hosts\":[\"api.anthropic.com\",\"*.github.com\"],
                      \"egress\":{\"tls\":\"Terminate\",\"passthroughHosts\":[\"pinned.example\"]}}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (let ((policy (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x"))
          (profile (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))
      ;; gr8's AllowPolicy: Admin tier at 10, for this Pod of this namespace alone.
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"tier\":\"Admin\",\"priority\":10,
                     \"subject\":{\"pods\":{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"agents\"}},
                                            \"podSelector\":{\"matchLabels\":{\"gr8s.io/gr8-run\":\"s-x\"}}}},
                     \"egress\":[{\"name\":\"gr8-allow\",\"action\":\"Accept\",
                                  \"to\":[{\"domainNames\":[\"api.anthropic.com\",\"*.github.com\"]}]}]}"))
                 (com.inuoe.jzon:stringify (gethash "spec" policy))))
      ;; gr8's RunSandboxProfile: the policy's egress, for this run's command alone.
      (let ((spec (gethash "spec" profile)))
        (is (equalp #("claude") (gethash "commands" spec)))
        (is (equal "s-x" (gethash "run" spec)))
        (is (equal "pinned.example" (aref (gethash "passthroughHosts" (gethash "egress" spec)) 0)))
        (is (equal "agents" (gethash "kubernetes.io/metadata.name"
                                     (gethash "matchLabels" (gethash "namespaceSelector" spec))))))
      ;; Its status says what it built.
      (let ((status (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))))
        (is (equalp '("ClusterNetworkPolicy" "SandboxProfile")
                    (sort (map 'list (lambda (o) (gethash "kind" o)) (gethash "built" status)) #'string<)))))
    ;; A change to the policy changes what was built.
    (gr8s.resources::update-core-resource
     store "gr8runs" "agents" "s-x"
     (lambda (current)
       (setf (gethash "hosts" (gethash "policy" (gethash "spec" current))) (vector "pypi.org"))
       current))
    (gr8s.server::reconcile-gr8runs store)
    (let* ((policy (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x"))
           (rule (aref (gethash "egress" (gethash "spec" policy)) 0)))
      (is (equalp #("pypi.org") (gethash "domainNames" (aref (gethash "to" rule) 0)))))
    ;; The run gone, so is all of it.
    (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x")))
    (is (null (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))))

(test gr8run-builds-only-what-its-policy-asks-for
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.resources::create-core-resource
     store "namespaces" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"agents\"}}") nil)
    (gr8s.resources::create-core-resource store "gr8runs" (gr8run-object "{}") "agents")
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x")))
    (is (null (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))
    (is (zerop (length (gethash "built" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))
                                #()))))))
