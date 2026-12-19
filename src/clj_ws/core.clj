(ns clj-ws.core
  "Websocket impl.
  https://www.rfc-editor.org/rfc/rfc6455"
  (:require [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-java-crypto.core :as crypto])
  (:import [java.util.concurrent.locks ReentrantLock]
           [clj_ws.core.java WSFrame WSFrame$IOStruct]))

(set! clojure.core/*warn-on-reflection* true)

;;; frame

(def st-ws-frame
  (-> (WSFrame$IOStruct.)
      (st/wrap
       (fn [^WSFrame frame]
         {:op (.op frame) :fin? (.fin frame) :mask (.mask frame) :data (.data frame)})
       (fn [{:keys [op fin? mask data]}]
         (WSFrame. (int op) (boolean fin?) mask data)))))

(defn mk-websocket
  "Make websocket."
  [stream mask?]
  (let [{is :input-stream os :output-stream} stream
        ^ReentrantLock lock (ReentrantLock.)
        awclose? (atom false)
        arclose? (atom false)
        write-fn (fn [{:keys [op] :as frame}]
                   (when-not @awclose?
                     (.lock lock)
                     (try
                       (when-not @awclose?
                         (when (= op WSFrame/OP_CLOSE)
                           (reset! awclose? true))
                         (st/write-struct st-ws-frame os (merge frame {:mask (when mask? (b/rand 4))}))
                         (st/flush os))
                       (finally
                         (.unlock lock)))))
        read-fn (fn []
                  (when-not @arclose?
                    (loop []
                      (let [{:keys [op fin? data] :as frame} (st/read-struct st-ws-frame is)]
                        (condp = op
                          WSFrame/OP_CLOSE (do
                                             (reset! arclose? true)
                                             nil)
                          WSFrame/OP_PING (do
                                            (write-fn {:op WSFrame/OP_PONG :fin? fin? :data data})
                                            (recur))
                          WSFrame/OP_PONG (recur)
                          WSFrame/OP_CONTINUATION frame
                          WSFrame/OP_TEXT frame
                          WSFrame/OP_BINARY frame
                          (throw (ex-info "invalid op" {:reason ::invalid-op :op op})))))))]
    {:stream stream
     :awclose? awclose?
     :arclose? arclose?
     :write-fn write-fn
     :read-fn read-fn}))

;;; handshake

(def websocket-uuid
  "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

(defn websocket-key->accept
  "Get accept from key."
  ^String [^String key]
  (-> (str key websocket-uuid) b/str->bytes crypto/sha1 b/bytes->base64))
