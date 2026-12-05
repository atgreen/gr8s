(require :asdf)

;;; The source is named relative to the checkout, so the header the generator writes
;;; ("Generated from ...") is the same wherever it runs: the release build regenerates
;;; this file when its .proto looks newer, and a header naming one machine's path made
;;; the build differ from the commit it was tagged from.
(let* ((root (uiop:pathname-directory-pathname
              (uiop:pathname-parent-directory-pathname *load-pathname*)))
       (*default-pathname-defaults* root)
       (source #p"proto/gr8s/node/v1/node.proto")
       (output (or (uiop:getenv "GR8S_NODE_PROTOCOL_OUTPUT")
                   (first (uiop:command-line-arguments))
                   (merge-pathnames "src/generated/node-v1-generated.lisp" root))))
  (asdf:load-system :ag-proto-cli)
  (load (merge-pathnames "src/generated/package.lisp" root))
  (funcall (find-symbol "COMPILE-PROTO-TO-LISP" "AG-PROTO-CLI")
           source :output-file output :package "GR8S.NODE.V1"))
