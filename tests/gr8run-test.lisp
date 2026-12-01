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
