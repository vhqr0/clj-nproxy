(ns clj-java-http.websocket
  "WebSocket client wrapper over JDK java.net.http."
  (:require [clj-java-http.core :as http])
  (:import [java.util.concurrent CompletableFuture]
           [java.net.http HttpClient WebSocket$Builder WebSocket$Listener]))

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
