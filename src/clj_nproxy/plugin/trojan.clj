(ns clj-nproxy.plugin.trojan
  "Trojan proxy impl.
  https://trojan-gfw.github.io/trojan/protocol"
  (:require [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-java-crypto.core :as crypto]
            [clj-nproxy.server :as server]
            [clj-nproxy.plugin.socks5 :as socks5]))

(set! clojure.core/*warn-on-reflection* true)

(def st-req
  (st/keys
   :auth st/st-http-line
   :cmd st/st-ubyte
   :addr socks5/st-addr
   :rsv st/st-http-line))

(defn valid-auth
  "Valid request auth."
  [{req-auth :auth :as req} auth]
  (if (= auth req-auth)
    req
    (throw (ex-info "invalid auth" {:reason ::invalid-auth :auth req-auth}))))

(defn valid-rsv
  "Valid request rsv."
  [{:keys [rsv] :as req}]
  (if (= rsv "")
    req
    (throw (ex-info "addr surplus" {:reason ::addr-surplus}))))

(defmethod server/mk-proxy-client :trojan [server {:keys [auth]} host port callback]
  (let [{os :output-stream} server]
    (st/write-struct st-req os {:auth auth :cmd 1 :addr {:atype 3 :host host :port port} :rsv ""})
    (st/flush os)
    (callback server)))

(defmethod server/mk-proxy-server :trojan [client {:keys [auth]} callback]
  (let [{is :input-stream} client
        {:keys [addr]} (-> (st/read-struct st-req is) (valid-auth auth) socks5/valid-cmd valid-rsv)
        {:keys [host port]} addr]
    (callback (assoc client :host host :port port))))

(defn password->auth
  "Get auth from password."
  ^String [^String password]
  (-> password b/str->bytes crypto/sha224 b/bytes->hex))

(defn edn->opts
  "Construct opts."
  [{:keys [password] :as opts}]
  (cond-> opts
    (some? password)
    (assoc :auth (password->auth password))))

(defmethod server/edn->proxy-client-opts :trojan [opts] (edn->opts opts))
(defmethod server/edn->proxy-server-opts :trojan [opts] (edn->opts opts))
