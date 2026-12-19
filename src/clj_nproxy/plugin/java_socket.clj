(ns clj-nproxy.plugin.java-socket
  "TCP net impl."
  (:require [clj-java-socket.core :as socket]
            [clj-nproxy.server :as server]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod server/mk-outbound :direct [_opts {:keys [host resolved-host port]} callback]
  (socket/mk-client {:host (or resolved-host host) :port port} callback))

(defmethod server/resolve :system [_opts host]
  (socket/get-host-addr host))

(defmethod server/mk-net-client :tcp [opts callback]
  (socket/mk-client opts callback))

(defmethod server/mk-net-server :tcp [opts callback]
  (socket/mk-server opts callback))
