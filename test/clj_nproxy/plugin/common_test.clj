(ns clj-nproxy.plugin.common-test
  (:require [clojure.test :refer [deftest is]]
            [clj-nproxy.server :as server]
            [clj-nproxy.plugin.common :as common]))

(deftest match-tag-test
  (is (= :proxy (common/match-host-tag "google.com" {"google.com" :proxy})))
  (is (= :proxy (common/match-host-tag "www.google.com" {"google.com" :proxy})))
  (is (= :proxy (common/match-host-tag "www.a.google.com" {"google.com" :proxy})))
  (is (= :block (common/match-host-tag "ads.google.com" {"google.com" :proxy "ads.google.com" :block})))
  (is (= nil (common/match-host-tag "baidu.com" {"google.com" :proxy})))
  (is (= :proxy (common/match-client-tag {:host "google.com"} {"google.com" :proxy} :direct)))
  (is (= :proxy (common/match-client-tag {:host "www.google.com"} {"google.com" :proxy} :direct)))
  (is (= :direct (common/match-client-tag {:host "baidu.com"} {"google.com" :proxy} :direct)))
  (is (= nil (common/match-client-tag {:host "ads.google.com" :tag :block} {"google.com" :proxy} :direct)))
  (is (= nil (common/match-client-tag {:host "baidu.com" :tag :direct} {"google.com" :proxy} :direct))))

(deftest thread-test
  (is (= {:type :test/log :inbound {:type :test/tag :inbound {:type :test/proxy}}}
         (-> {:type :thread :inbounds [{:type :test/proxy} {:type :test/tag} {:type :test/log}]}
             server/edn->inbound-opts))))
