(ns clj-nproxy.net.doh-json
  "DoH json resolve impl."
  (:require [clj-java-http.core :as http]
            [clj-doh-json.core :as doh]
            [clj-nproxy.net :as net]))

(set! clojure.core/*warn-on-reflection* true)

(defmethod net/resolve :doh-json [{:keys [client doh-cache doh-type] :or {doh-type "A"} :as opts} host]
  (let [response (doh/cached-request doh-cache (force client) opts host doh-type)
        addrs (doh/response->addrs response doh-type)]
    (if (seq addrs)
      (rand-nth addrs)
      (throw (ex-info "doh no answers" {:reason ::doh-no-answers :result response})))))

(defmethod net/edn->resolve-opts :doh-json [{:keys [doh-ttl-ms] :or {doh-ttl-ms 30000} :as opts}]
  (assoc opts :client (delay (http/->client opts)) :doh-cache (doh/mk-cache doh-ttl-ms)))
