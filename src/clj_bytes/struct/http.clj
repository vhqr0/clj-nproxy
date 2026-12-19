(ns clj-bytes.struct.http
  "HTTP/1.x header struct utils."
  (:require [clojure.string :as str]
            [clj-bytes.struct :as st]))

(set! clojure.core/*warn-on-reflection* true)

(defn unpack-header
  "Unpack text to header kv."
  [^String s]
  (let [kv (str/split s #":" 2)]
    (if (= 2 (count kv))
      (let [[k v] kv]
        [(str/lower-case (str/trim k)) (str/trim v)])
      (throw (ex-info "invalid header" {:reason ::invalid-header :header s})))))

(defn unpack-http
  "Unpack text (before \r\n\r\n) to http."
  [^String s]
  (let [lines (str/split s #"\r\n" -1)
        first-line (first lines)
        headers (->> (rest lines) (map unpack-header) (into {}))]
    [first-line headers]))

(defn pack-http
  "Pack http (before \r\n\r\n) to text."
  ^String [first-line headers]
  (let [lines (->> headers (map (fn [[k v]] (str k ": " v))))]
    (->> (cons first-line lines) (str/join "\r\n"))))

(defn unpack-reqline
  "Unpack request line."
  [^String s]
  (let [sp (str/split s #"\s+" 3)]
    (if (= 3 (count sp))
      sp
      (throw (ex-info "invalid request line" {:reason ::invalid-reqline :reqline s})))))

(defn unpack-req
  "Unpack request."
  [^String s]
  (let [[first-line headers] (unpack-http s)
        [method path version] (unpack-reqline first-line)]
    {:method method :path path :version version :headers headers}))

(defn pack-req
  "Pack request."
  ^String [{:keys [method path version headers]
            :or {method "GET" path "/" version "HTTP/1.1"}}]
  (pack-http (format "%s %s %s" method path version) headers))

(defn unpack-respline
  "Unpack response line."
  [^String s]
  (let [sp (str/split s #"\s+" 3)]
    (if (= 3 (count sp))
      sp
      (throw (ex-info "invalid response line" {:reason ::invalid-respline :respline s})))))

(defn unpack-resp
  "Unpack response."
  [^String s]
  (let [[first-line headers] (unpack-http s)
        [version status reason] (unpack-respline first-line)]
    {:version version :status status :reason reason :headers headers}))

(defn pack-resp
  "Pack response."
  ^String [{:keys [version status reason headers]
            :or {version "HTTP/1.1" status "200" reason "OK"}}]
  (pack-http (format "%s %s %s" version status reason) headers))

(def st-http-req
  (-> (st/->st-line "\r\n\r\n")
      (st/wrap unpack-req pack-req)))

(def st-http-resp
  (-> (st/->st-line "\r\n\r\n")
      (st/wrap unpack-resp pack-resp)))

(def hostport-re #"^([^:]+)(:(\d+))?$")
(def bracketed-hostport-re #"^\[([^\[\]]+)\](:(\d+))?$")

(defn unpack-hostport
  "Unpack host port."
  [^String s]
  (let [re (if (= \[ (first s)) bracketed-hostport-re hostport-re)]
    (if-let [matches (re-matches re s)]
      (let [host (get matches 1)
            port (some-> (get matches 3) parse-long)]
        [host port])
      (throw (ex-info "invalid hostport" {:reason ::invalid-hostport :hostport s})))))

(defn pack-hostport
  "Pack host port."
  ^String [host port]
  (let [fmt (if (str/index-of host ":") "[%s]:%d" "%s:%d")]
    (format fmt host port)))
