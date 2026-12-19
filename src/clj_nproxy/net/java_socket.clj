(ns clj-nproxy.net.java-socket
  "TCP net impl."
  (:require [clj-java-socket.core :as socket]
            [clj-nproxy.net :as net]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod net/mk-net-client :tcp [opts callback]
  (socket/mk-client opts callback))

(defmethod net/mk-net-server :tcp [opts callback]
  (socket/mk-server opts callback))

;;; resolve

(defmethod net/resolve :system [_opts host]
  (socket/get-host-addr host))
