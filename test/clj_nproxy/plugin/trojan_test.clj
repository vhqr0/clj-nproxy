(ns clj-nproxy.plugin.trojan-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.struct :as st]
            [clj-nproxy.server :as server]
            [clj-nproxy.plugin.trojan :as trojan]))

(deftest password->auth-test
  (is (= "ea09ae9cc6768c50fcee903ed054556e5bfc8347907f12598aa24193"
         (trojan/password->auth "hello"))))

(deftest trojan-test
  (is (some? (st/sim-conn
              (fn [server]
                (server/mk-proxy-client
                 server
                 (server/edn->proxy-client-opts {:type :trojan :password "hello"})
                 "example.com" 80 (fn [_])))
              (fn [client]
                (server/mk-proxy-server
                 client
                 (server/edn->proxy-server-opts {:type :trojan :password "hello"})
                 (fn [{:keys [host port]}]
                   (assert (= ["example.com" 80] [host port]))))))))
  (is (thrown? Exception
               (st/sim-conn
                (fn [server]
                  (server/mk-proxy-client
                   server
                   (server/edn->proxy-client-opts {:type :trojan :password "hello"})
                   "example.com" 80 (fn [_])))
                (fn [client]
                  (server/mk-proxy-server
                   client
                   (server/edn->proxy-server-opts {:type :trojan :password "bad"})
                   (fn [_])))))))
