(ns clj-nproxy.plugin.socks5-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.struct :as st]
            [clj-nproxy.server :as server]
            clj-nproxy.plugin.socks5))

(deftest socks5-test
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-proxy-client server {:type :socks5} "example.com" 80 (fn [_])))
              (fn [client]
                (server/mk-proxy-server client {:type :socks5} (fn [_]))))))
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-proxy-client
                 server
                 {:type :socks5 :auth {:username "user" :password "pwd"}}
                 "example.com" 80 (fn [_])))
              (fn [client]
                (server/mk-proxy-server
                 client
                 {:type :socks5 :auth {:username "user" :password "pwd"}}
                 (fn [_])))))))
