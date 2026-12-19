(ns clj-vmess.core-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-vmess.core :as vmess]))

(deftest checksum-test
  (is (= "3610a686"
         (-> "hello" b/str->bytes vmess/crc32 b/bytes->hex)))
  (is (= "4f9f2cab"
         (-> "hello" b/str->bytes vmess/fnv1a b/bytes->hex))))

(deftest shake128-test
  (let [test-read-fn (vmess/shake128-read-fn (b/str->bytes "hello"))]
    (is (= "8eb4b6a9"
           (b/bytes->hex (test-read-fn 4))))
    (is (= "32f28033"
           (b/bytes->hex (test-read-fn 4))))))

(defn sim-vmess
  "Simulate vmess connection."
  [opts]
  (let [id (vmess/->id (str (random-uuid)))]
    (st/sim-conn
     (fn [server]
       (let [{is :input-stream os :output-stream}
             (vmess/wrap-client server (merge {:id id :host "example.com" :port 80} opts))]
         (st/write os (b/rand 4))
         (st/flush os)
         (st/read-bytes is 4)
         (st/close os)
         (st/read-eof is)))
     (fn [client]
       (let [{is :input-stream os :output-stream :keys [host port]}
             (vmess/wrap-server client {:id id})]
         (assert (= ["example.com" 80] [host port]))
         (let [b (st/read-bytes is 4)]
           (st/write os b)
           (st/flush os)
           (st/close os)
           (st/read-eof is)))))))

(deftest vmess-test
  (is (some? (sim-vmess {})))
  (is (some? (sim-vmess {:sec :chacha20poly1305})))
  (is (some? (sim-vmess {:use-mask? false :use-padding? false}))))
