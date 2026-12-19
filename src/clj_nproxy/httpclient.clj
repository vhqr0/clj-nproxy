(ns clj-nproxy.httpclient
  "HTTP/WebSocket client net impl."
  (:require [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-java-http.core :as http]
            [clj-java-http.websocket :as ws]
            [clj-doh-json.core :as doh]
            [clj-nproxy.net :as net])
  (:import [java.nio ByteBuffer]
           [java.net.http WebSocket]))

(set! clojure.core/*warn-on-reflection* true)

;;; websocket

(defn queue->read-fn
  [queue]
  (fn []
    (when-some [data (ws/queue-take queue)]
      (let [data (cond-> data (string? data) b/str->bytes)]
        (if (zero? (b/length data))
          (recur)
          data)))))

(defmethod net/mk-net-client :ws [{:keys [client uri] :as opts} callback]
  (let [{:keys [^WebSocket websocket queue]} (ws/queued-websocket-connect (force client) opts)
        read-fn (queue->read-fn queue)
        write-fn (fn [b] @(.sendBinary websocket (ByteBuffer/wrap (bytes b)) true))
        close-fn (fn [] @(.sendClose websocket WebSocket/NORMAL_CLOSURE ""))]
    (with-open [_ (st/mk-closeable close-fn)]
      (callback {:ws/websocket websocket :ws/uri uri
                 :input-stream (st/read-fn->buffered-input-stream read-fn)
                 :output-stream (st/write-fn->buffered-output-stream write-fn close-fn)}))))

(defmethod net/edn->net-client-opts :ws [opts]
  (assoc opts :client (delay (http/->client opts))))

;;; doh-json

(defmethod net/resolve :doh-json [{:keys [client doh-cache doh-type] :or {doh-type "A"} :as opts} host]
  (let [response (doh/cached-request doh-cache (force client) opts host doh-type)
        addrs (doh/response->addrs response doh-type)]
    (if (seq addrs)
      (rand-nth addrs)
      (throw (ex-info "doh no answers" {:reason ::doh-no-answers :result response})))))

(defmethod net/edn->resolve-opts :doh-json [{:keys [doh-ttl-ms] :or {doh-ttl-ms 30000} :as opts}]
  (assoc opts :client (delay (http/->client opts)) :doh-cache (doh/mk-cache doh-ttl-ms)))
