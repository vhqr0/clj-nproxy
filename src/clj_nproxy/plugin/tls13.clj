(ns clj-nproxy.plugin.tls13
  "TLS 1.3 wrap impl."
  (:require [clj-tls13.core :as tls13]
            [clj-nproxy.server :as server]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod server/mk-wrap-client :tls13 [server opts callback]
  (tls13/mk-client server opts callback))

(defmethod server/mk-wrap-server :tls13 [client opts callback]
  (tls13/mk-server client opts callback))
