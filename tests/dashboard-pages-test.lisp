;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify the pages gr8s serves parse as JavaScript. A syntax error anywhere in a page's
;;;; script stops all of it, and no Lisp test reads the page: the Network view sat on
;;;; "Reading the cluster's flows..." for every release from #609 on (podster-85rn).

(in-package #:gr8s/tests)
(def-suite dashboard-pages :in gr8s)
(in-suite dashboard-pages)

(defun page-scripts (html)
  "Each inline <script> in HTML, as (module-p . text)."
  (let ((scripts '()) (start 0))
    (loop
      (let ((open (search "<script" html :start2 start)))
        (unless open (return (nreverse scripts)))
        (let* ((tag-end (position #\> html :start open))
               (close (search "</script>" html :start2 tag-end))
               (tag (subseq html open tag-end)))
          (unless (search "src=" tag)
            (push (cons (and (search "type=\"module\"" tag) t)
                        (subseq html (1+ tag-end) close))
                  scripts))
          (setf start (+ close (length "</script>"))))))))

(defun node-syntax-error (script module-p)
  "NODE's complaint about SCRIPT, NIL when it parses, or :NO-NODE when node can't run."
  (uiop:with-temporary-file (:pathname path :type (if module-p "mjs" "js") :keep nil)
    (with-open-file (out path :direction :output :if-exists :supersede :external-format :utf-8)
      (write-string script out))
    (handler-case
        (multiple-value-bind (output errors status)
            (uiop:run-program (list "node" "--check" (namestring path))
                              :output :string :error-output :string :ignore-error-status t)
          (declare (ignore output))
          (and (/= status 0) errors))
      (error () :no-node))))

(test the-dashboard-pages-scripts-parse
  (block pages
    (dolist (page '("dashboard-network.html" "dashboard-agent.html" "dashboard-lisp.html" "browser-node.html"))
      (let ((scripts (page-scripts (uiop:read-file-string
                                    (asdf:system-relative-pathname "gr8s" (format nil "src/server/~A" page))))))
        (is (plusp (length scripts)) "~A has no inline script" page)
        (dolist (script scripts)
          (let ((problem (node-syntax-error (cdr script) (car script))))
            (when (eq problem :no-node)
              (skip "node is not available to parse the dashboard's pages")
              (return-from pages))
            (is (null problem) "~A's script doesn't parse:~%~A" page problem)))))))
