(ns clj-nproxy.net.vmess
  "Vmess proxy net impl."
  (:require [clj-vmess.core :as vmess]
            [clj-nproxy.net :as net]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod net/mk-proxy-client :vmess [server opts host port callback]
  (callback (merge server (vmess/wrap-client server (assoc opts :host host :port port)))))

(defmethod net/mk-proxy-server :vmess [client opts callback]
  (callback (merge client (vmess/wrap-server client opts))))

(defmethod net/edn->proxy-client-opts :vmess [{:keys [uuid] :as opts}]
  (assoc opts :id (vmess/->id uuid)))

(defmethod net/edn->proxy-server-opts :vmess [{:keys [uuid] :as opts}]
  (assoc opts :id (vmess/->id uuid)))
