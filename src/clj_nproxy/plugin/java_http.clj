(ns clj-nproxy.plugin.java-http
  "Java HTTP client websocket net and doh json resolve impl."
  (:require [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-java-http.core :as http]
            [clj-java-http.websocket :as ws]
            [clj-java-http.doh-json :as doh]
            [clj-nproxy.server :as server])
  (:import [java.util.concurrent BlockingQueue LinkedBlockingQueue]
           [java.nio ByteBuffer]
           [java.net.http HttpClient WebSocket WebSocket$Listener]
           [clj_java_http.websocket.java QueuedWebSocketListener QueuedWebSocketListener$Message]))

(set! clojure.core/*warn-on-reflection* true)

;;; websocket

(defn queue->read-fn
  [^BlockingQueue queue]
  (fn []
    (let [^QueuedWebSocketListener$Message message (.take queue)
          data (.data message)]
      (when (some? data)
        (let [data (cond-> data (string? data) b/str->bytes)]
          (if (zero? (b/length data))
            (recur)
            data))))))

(defmethod server/mk-net-client :ws [{:keys [client uri] :as opts} callback]
  (let [^BlockingQueue queue (LinkedBlockingQueue. 4096)
        ^WebSocket$Listener listener (QueuedWebSocketListener. queue)
        ^HttpClient client (force client)
        ^WebSocket websocket @(ws/websocket-connect client (assoc opts :listener listener))
        read-fn (queue->read-fn queue)
        write-fn (fn [b] @(.sendBinary websocket (ByteBuffer/wrap (bytes b)) true))
        close-fn (fn [] @(.sendClose websocket WebSocket/NORMAL_CLOSURE ""))]
    (with-open [_ (st/mk-closeable close-fn)]
      (callback {:ws/websocket websocket :ws/uri uri
                 :input-stream (st/read-fn->buffered-input-stream read-fn)
                 :output-stream (st/write-fn->buffered-output-stream write-fn close-fn)}))))

(defmethod server/edn->net-client-opts :ws [opts]
  (assoc opts :client (delay (http/->client opts))))

;;; doh-json

(defmethod server/resolve :doh-json [{:keys [client doh-cache doh-type] :or {doh-type "A"} :as opts} host]
  (let [response (doh/cached-request doh-cache (force client) opts host doh-type)
        addrs (doh/response->addrs response doh-type)]
    (if (seq addrs)
      (rand-nth addrs)
      (throw (ex-info "doh no answers" {:reason ::doh-no-answers :result response})))))

(defmethod server/edn->resolve-opts :doh-json [{:keys [doh-ttl-ms] :or {doh-ttl-ms 30000} :as opts}]
  (assoc opts :client (delay (http/->client opts)) :doh-cache (doh/mk-cache doh-ttl-ms)))
