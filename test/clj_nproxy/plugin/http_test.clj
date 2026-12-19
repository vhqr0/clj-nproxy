(ns clj-nproxy.plugin.http-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-bytes.struct.http :as http]
            [clj-nproxy.server :as server]
            clj-nproxy.plugin.http))

(deftest http-test
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-proxy-client server {:type :http} "example.com" 80 (fn [_])))
              (fn [client]
                (server/mk-proxy-server
                 client {:type :http}
                 (fn [{:keys [host port]}]
                   (assert (= ["example.com" 80] [host port])))))))))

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
                    (fn [{os :output-stream :keys [host port]}]
                      (assert (= ["example.com" 80] [host port]))
                      (st/write os (b/rand 1))
                      (st/close os)))))))))
  (is (thrown? Exception
               (st/sim-conn
                (fn [{os :output-stream}]
                  (st/write-struct http/st-http-req os {:path "/" :headers {"connection" "upgrade"}})
                  (st/flush os))
                (fn [client]
                  (server/mk-wrap-server client {:type :ws} (fn [_])))))))
