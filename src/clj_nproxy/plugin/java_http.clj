(ns clj-nproxy.plugin.java-http
  "Java HTTP client websocket net impl."
  (:require [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-java-http.core :as http]
            [clj-java-http.websocket :as ws]
            [clj-nproxy.server :as server])
  (:import [java.nio ByteBuffer]
           [java.net.http WebSocket]))

(set! clojure.core/*warn-on-reflection* true)

(defn queue->read-fn
  [queue]
  (fn []
    (when-some [data (ws/queue-take queue)]
      (let [data (cond-> data (string? data) b/str->bytes)]
        (if (zero? (b/length data))
          (recur)
          data)))))

(defmethod server/mk-net-client :ws [{:keys [client uri] :as opts} callback]
  (let [{:keys [^WebSocket websocket queue]} (ws/queued-websocket-connect (force client) opts)
        read-fn (queue->read-fn queue)
        write-fn (fn [b] @(.sendBinary websocket (ByteBuffer/wrap (bytes b)) true))
        close-fn (fn [] @(.sendClose websocket WebSocket/NORMAL_CLOSURE ""))]
    (with-open [_ (st/mk-closeable close-fn)]
      (callback {:ws/websocket websocket :ws/uri uri
                 :input-stream (st/read-fn->buffered-input-stream read-fn)
                 :output-stream (st/write-fn->buffered-output-stream write-fn close-fn)}))))

(defmethod server/edn->net-client-opts :ws [opts]
  (assoc opts :client (delay (http/->client opts))))
