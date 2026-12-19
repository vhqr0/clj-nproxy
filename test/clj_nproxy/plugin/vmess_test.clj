(ns clj-nproxy.plugin.vmess-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-nproxy.server :as server]
            clj-nproxy.plugin.vmess))

(deftest vmess-test
  (let [uuid (str (random-uuid))]
    (is (some? (st/sim-conn
                (fn [server]
                  (server/mk-proxy-client
                   server
                   (server/edn->proxy-client-opts {:type :vmess :uuid uuid})
                   "example.com" 80
                   (fn [{is :input-stream os :output-stream}]
                     (st/write os (b/rand 4))
                     (st/flush os)
                     (st/read-bytes is 4)
                     (st/close os)
                     (st/read-eof is))))
                (fn [client]
                  (server/mk-proxy-server
                   client
                   (server/edn->proxy-server-opts {:type :vmess :uuid uuid})
                   (fn [{is :input-stream os :output-stream :keys [host port]}]
                     (assert (= ["example.com" 80] [host port]))
                     (let [b (st/read-bytes is 4)]
                       (st/write os b)
                       (st/flush os)
                       (st/close os)
                       (st/read-eof is))))))))))
