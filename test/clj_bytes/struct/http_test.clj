(ns clj-bytes.struct.http-test
  (:require [clojure.test :refer [deftest is]]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-bytes.struct.http :as http]))

(deftest header-struct-test
  (is (= ["GET / HTTP/1.1" {"host" "example.com" "connection" "open"}]
         (http/unpack-http "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: open")))
  (is (= "GET / HTTP/1.1\r\nhost: example.com\r\nconnection: open"
         (http/pack-http "GET / HTTP/1.1" {"host" "example.com" "connection" "open"})))
  (is (= "GET / HTTP/1.1\r\n\r\n"
         (b/bytes->str (st/pack http/st-http-req {}))))
  (is (= {:method "GET" :path "/" :version "HTTP/1.1" :headers {}}
         (st/unpack http/st-http-req (b/str->bytes "GET / HTTP/1.1\r\n\r\n")))))

(deftest hostport-struct-test
  (is (= ["example.com" 80]
         (http/unpack-hostport "example.com:80")))
  (is (= ["2000::1" 443]
         (http/unpack-hostport "[2000::1]:443")))
  (is (= ["example.com" nil]
         (http/unpack-hostport "example.com")))
  (is (= ["2000::1" nil]
         (http/unpack-hostport "[2000::1]")))
  (is (= "example.com:80"
         (http/pack-hostport "example.com" 80)))
  (is (= "[2000::1]:443"
         (http/pack-hostport "2000::1" 443))))
