(ns clj-ws.core-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-ws.core :as ws])
  (:import [clj_ws.core.java WSFrame]))

(deftest ws-accept-test
  (is (= "ICX+Yqv66kxgM0FcWaLWlFLwTAI="
         (ws/websocket-key->accept (b/bytes->base64 (byte-array 16))))))

(deftest ws-test
  (is (some? (st/sim-conn
              (fn [server]
                (let [{:keys [read-fn write-fn]} (ws/mk-websocket server true)]
                  (write-fn {:op WSFrame/OP_PING :fin? true :data (b/str->bytes "ping")})
                  (write-fn {:op WSFrame/OP_BINARY :fin? true :data (b/str->bytes "hello")})
                  (assert (= "hello" (-> (read-fn) :data b/bytes->str)))
                  (assert (nil? (read-fn)))
                  (write-fn {:op WSFrame/OP_CLOSE :fin? true :data (byte-array 0)})))
              (fn [client]
                (let [{:keys [read-fn write-fn]} (ws/mk-websocket client false)
                      {:keys [data]} (read-fn)]
                  (write-fn {:op WSFrame/OP_BINARY :fin? true :data data})
                  (write-fn {:op WSFrame/OP_CLOSE :fin? true :data (byte-array 0)})
                  (assert (nil? (read-fn)))))))))
