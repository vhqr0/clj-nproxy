(ns clj-java-http.websocket
  "WebSocket client wrapper over JDK java.net.http."
  (:require [clj-java-http.core :as http])
  (:import [java.util.concurrent CompletableFuture BlockingQueue LinkedBlockingQueue]
           [java.net.http HttpClient WebSocket WebSocket$Builder WebSocket$Listener]
           [clj_java_http.websocket.java QueuedWebSocketListener QueuedWebSocketListener$Message]))

(set! clojure.core/*warn-on-reflection* true)

(defn websocket-builder-apply-headers
  ^WebSocket$Builder [^WebSocket$Builder builder {:keys [headers]}]
  (->> (http/flatten-headers-map headers)
       (reduce
        (fn [^WebSocket$Builder builder [key val]]
          (.header builder key val))
        builder)))

(defn websocket-builder-apply-sub-protocols
  ^WebSocket$Builder [^WebSocket$Builder builder {:keys [sub-protocols]}]
  (cond-> builder
    (seq sub-protocols)
    (.subprotocols
     (-> sub-protocols first http/as-string)
     (->> sub-protocols rest (map http/as-string) object-array))))

(defn websocket-builder-apply-timeout
  ^WebSocket$Builder [^WebSocket$Builder builder {:keys [websocket-timeout timeout]}]
  (let [timeout (or websocket-timeout timeout)]
    (cond-> builder
      (some? timeout) (.connectTimeout (http/as-duration timeout)))))

(defn websocket-connect
  (^CompletableFuture [opts]
   (websocket-connect (http/->client opts) opts))
  (^CompletableFuture [^HttpClient client opts]
   (let [{:keys [uri ^WebSocket$Listener listener]} opts]
     (-> (.newWebSocketBuilder client)
         (websocket-builder-apply-headers opts)
         (websocket-builder-apply-sub-protocols opts)
         (websocket-builder-apply-timeout opts)
         (.buildAsync (http/as-uri uri) listener)))))

;;; queued

(defn queued-websocket-connect
  "Connect websocket with a queued listener, block until connected.
  Return {:keys [websocket queue]}, take received messages via queue-take."
  ([opts]
   (queued-websocket-connect (http/->client opts) opts))
  ([^HttpClient client {:keys [queue-size] :or {queue-size 4096} :as opts}]
   (let [queue (LinkedBlockingQueue. (int queue-size))
         listener (QueuedWebSocketListener. queue)
         ^WebSocket websocket @(websocket-connect client (assoc opts :listener listener))]
     {:websocket websocket :queue queue})))

(defn queue-take
  "Take next message data from queue, block until available.
  Return String for text, bytes for binary, nil on close or error."
  [^BlockingQueue queue]
  (let [^QueuedWebSocketListener$Message message (.take queue)]
    (.data message)))
