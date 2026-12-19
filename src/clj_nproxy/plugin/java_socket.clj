(ns clj-nproxy.plugin.java-socket
  "TCP net impl."
  (:require [clj-java-socket.core :as socket]
            [clj-nproxy.server :as server]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod server/mk-net-client :tcp [opts callback]
  (socket/mk-client opts callback))

(defmethod server/mk-net-server :tcp [opts callback]
  (socket/mk-server opts callback))

;;; resolve

(defmethod server/resolve :system [_opts host]
  (socket/get-host-addr host))
