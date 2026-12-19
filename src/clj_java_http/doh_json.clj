(ns clj-java-http.doh-json
  "DNS over HTTPS JSON API client.
  - https://dns.google/resolve (https://8.8.8.8/resolve)
  - https://cloudflare-dns.com/dns-query (https://1.1.1.1/dns-query)
  - https://dns.alidns.com/resolve (https://223.5.5.5/resolve)
  - https://doh.pub/resolve
  - https://dns.adguard-dns.com/resolve
  - https://dns.nextdns.io/dns-query"
  (:require [clojure.core.cache.wrapped :as cachew]
            [clojure.data.json :as json]
            [clj-java-http.core :as http])
  (:import [java.net URLEncoder]
           [java.nio.charset StandardCharsets]))

(set! clojure.core/*warn-on-reflection* true)

(defn request
  "Send doh json request, return parsed response."
  ([opts name type]
   (request (http/->client opts) opts name type))
  ([client opts name type]
   (let [opts (-> opts
                  (assoc :method "GET" :as :string)
                  (update :uri (partial format "%s?name=%s&type=%s") (URLEncoder/encode ^String name StandardCharsets/UTF_8) type)
                  (update :headers assoc "accept" "application/dns-json"))
         response (http/request client opts)
         status (http/response->status response)]
     (if (= status 200)
       (-> response http/response->body json/read-str)
       (throw (ex-info "invalid doh http status" {:reason ::invalid-doh-http-status :status status :name name :type type}))))))

(defn response->addrs
  "Get addrs of type from parsed response."
  [response type]
  (when (= 0 (get response "Status"))
    (let [type (case type "A" 1 "AAAA" 28)]
      (->> (get response "Answer") (keep #(when (= type (get % "type")) (get % "data")))))))

(defn mk-cache
  "Make ttl cache for doh responses."
  [ttl-ms]
  (cachew/ttl-cache-factory {} {:ttl ttl-ms}))

(defn cached-request
  "Send doh json request via cache, return parsed response."
  [cache client opts name type]
  (cachew/lookup-or-miss cache [name type] (fn [[name type]] (request client opts name type))))
