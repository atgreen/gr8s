;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; The Nodes tab of `gr8s dashboard' (podster-4os9): the cluster's nodes, and Add node,
;;;; which asks the cluster for a NodeJoin (node-joins.lisp) with the reader's own
;;;; credentials and shows its command to paste on the new machine. The page then
;;;; watches the list until the node has joined and is Ready.

(in-package #:gr8s.server)

(defparameter +dashboard-nodes-html+ #.(dashboard-agent-asset-text "dashboard-nodes.html"))

(defun node-condition-status (node type)
  "The status (\"True\", \"False\", \"Unknown\") of NODE's condition TYPE, or NIL."
  (let ((condition (find type (gethash "conditions" (gethash "status" node (core-object)) #())
                         :key (lambda (condition) (gethash "type" condition)) :test #'equal)))
    (and condition (gethash "status" condition))))

(defun dashboard-node-summary (node)
  "What the Nodes tab shows of NODE, a Node object."
  (let* ((metadata (gethash "metadata" node (core-object)))
         (status (gethash "status" node (core-object)))
         (address (find "InternalIP" (gethash "addresses" status #())
                        :key (lambda (address) (gethash "type" address)) :test #'equal)))
    (gr8s-diagnose::object
     "name" (gethash "name" metadata)
     "ready" (or (node-condition-status node "Ready") "Unknown")
     "version" (gethash "kubeletVersion" (gethash "nodeInfo" status (core-object)) "")
     "address" (if address (gethash "address" address) "")
     "created" (gethash "creationTimestamp" metadata ""))))

(defun dashboard-nodes-list (config)
  "The cluster's nodes as the tab shows them; signals when the cluster won't list them."
  (multiple-value-bind (body status) (debug-api-request-json config "GET" "/api/v1/nodes")
    (unless (eql status 200)
      (error "the cluster answered ~A~@[: ~A~]" status (and (hash-table-p body) (gethash "message" body))))
    (map 'vector #'dashboard-node-summary (gethash "items" body #()))))

(defun dashboard-node-join (config name ttl)
  "Ask the cluster for a NodeJoin for NAME lasting TTL seconds: (values status-object nil),
or (values nil message http-status) when it refuses."
  (multiple-value-bind (body status)
      (debug-api-request-json config "POST" "/apis/gr8s.io/v1/nodejoins"
                              :body (core-object "apiVersion" "gr8s.io/v1" "kind" "NodeJoin"
                                                 "metadata" (core-object "name" name)
                                                 "spec" (core-object "ttlSeconds" ttl)))
    (if (eql status 201)
        (gethash "status" body)
        (values nil (or (and (hash-table-p body) (gethash "message" body))
                        (format nil "the cluster answered ~A" status))
                status))))

(defun dashboard-nodes-dispatch (config base request)
  "Serve the Nodes tab under BASE, /nodes/<token>/, against CONFIG's cluster."
  (let ((rest (subseq (hunchentoot:script-name request) (min (length base) (length (hunchentoot:script-name request))))))
    (setf (hunchentoot:header-out :cache-control) "no-store")
    (flet ((json (status value)
             (setf (hunchentoot:return-code*) status (hunchentoot:content-type*) "application/json")
             (com.inuoe.jzon:stringify value)))
      (cond
        ((member rest '("" "index.html") :test #'equal)
         (setf (hunchentoot:content-type*) "text/html; charset=utf-8"
               (hunchentoot:header-out :referrer-policy) "no-referrer")
         +dashboard-nodes-html+)
        ((equal rest "nodes")
         (handler-case (json 200 (gr8s-diagnose::object "nodes" (dashboard-nodes-list config)))
           (error (condition) (json 502 (gr8s-diagnose::object "error" (princ-to-string condition))))))
        ((equal rest "join")
         (let ((name (hunchentoot:get-parameter "name" request))
               (ttl (ignore-errors (parse-integer (hunchentoot:get-parameter "ttl" request)))))
           (cond ((not (eql :post (hunchentoot:request-method request)))
                  (json 405 (gr8s-diagnose::object "error" "POST it")))
                 ;; The command holds a join token: only this dashboard's page may ask for one.
                 ((not (dashboard-agent-same-origin-p request))
                  (json 403 (gr8s-diagnose::object "error" "a node is added only from the dashboard's own page")))
                 ((not (and (stringp name) (plusp (length name)) ttl))
                  (json 400 (gr8s-diagnose::object "error" "name the node and say how long the command works")))
                 (t (handler-case
                        (multiple-value-bind (join message status) (dashboard-node-join config name ttl)
                          (if join
                              (json 200 join)
                              (json (if (member status '(400 403 404 409 422)) status 502)
                                    (gr8s-diagnose::object "error" message))))
                      (error (condition)
                        (json 502 (gr8s-diagnose::object "error" (princ-to-string condition)))))))))
        (t (setf (hunchentoot:return-code*) hunchentoot:+http-not-found+ (hunchentoot:content-type*) "text/plain")
           "gr8s dashboard: not found")))))
