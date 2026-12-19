(ns clj-nproxy.plugin.vmess
  "Vmess proxy net impl."
  (:require [clj-vmess.core :as vmess]
            [clj-nproxy.server :as server]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod server/mk-proxy-client :vmess [server opts host port callback]
  (callback (merge server (vmess/wrap-client server (assoc opts :host host :port port)))))

(defmethod server/mk-proxy-server :vmess [client opts callback]
  (callback (merge client (vmess/wrap-server client opts))))

(defmethod server/edn->proxy-client-opts :vmess [{:keys [uuid] :as opts}]
  (assoc opts :id (vmess/->id uuid)))

(defmethod server/edn->proxy-server-opts :vmess [{:keys [uuid] :as opts}]
  (assoc opts :id (vmess/->id uuid)))
