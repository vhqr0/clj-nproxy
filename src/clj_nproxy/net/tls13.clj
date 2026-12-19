(ns clj-nproxy.net.tls13
  "TLS 1.3 wrap impl."
  (:require [clj-tls13.core :as tls13]
            [clj-nproxy.net :as net]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod net/mk-wrap-client :tls13 [server opts callback]
  (tls13/mk-client server opts callback))

(defmethod net/mk-wrap-server :tls13 [client opts callback]
  (tls13/mk-server client opts callback))
