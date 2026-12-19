(ns clj-nproxy.plugin.http-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-nproxy.server :as server]
            clj-nproxy.plugin.http))

(deftest http-test
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-proxy-client server {:type :http} "example.com" 80 (fn [_])))
              (fn [client]
                (server/mk-proxy-server client {:type :http} (fn [_])))))))

(deftest ws-test
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-wrap-client
                 server {:type :ws}
                 (fn [server]
                   (server/mk-proxy-client
                    server {:type :http} "example.com" 80
                    (fn [{is :input-stream}]
                      (st/read-bytes is 1))))))
              (fn [client]
                (server/mk-wrap-server
                 client {:type :ws}
                 (fn [client]
                   (server/mk-proxy-server
                    client {:type :http}
                    (fn [{os :output-stream}]
                      (st/write os (b/rand 1))
                      (st/close os))))))))))
