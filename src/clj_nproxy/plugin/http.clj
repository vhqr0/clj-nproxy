(ns clj-nproxy.plugin.http
  "HTTP proxy / Websocket net impl."
  (:require [clojure.string :as str]
            [clj-bytes.core :as b]
            [clj-bytes.struct :as st]
            [clj-bytes.struct.http :as http]
            [clj-ws.core :as ws]
            [clj-nproxy.server :as server])
  (:import [java.io InputStream OutputStream ByteArrayInputStream SequenceInputStream]
           [clj_ws.core.java WSFrame]))

(set! clojure.core/*warn-on-reflection* true)

(defn valid-version
  "Valid request/response version."
  [{:keys [version] :as http}]
  (if (= "http/1.1" (str/lower-case version))
    http
    (throw (ex-info "invalid version" {:reason ::invalid-version :version version}))))

(defn valid-method
  "Valid request method."
  [{req-method :method :as req} method]
  (if (= method (str/lower-case req-method))
    req
    (throw (ex-info "invalid method" {:reason ::invalid-method :method req-method}))))

(defn valid-status
  "Valid response status."
  [{resp-status :status :as resp} status]
  (if (= status resp-status)
    resp
    (throw (ex-info "invalid status" {:reason ::invalid-status :status resp-status}))))

(defn valid-connection
  "Valid request/response connection."
  [{:keys [headers] :as http} protocol]
  (let [{:strs [connection upgrade]} headers
        connection (some-> connection str/lower-case)
        upgrade (some-> upgrade str/lower-case)]
    (if (= connection "upgrade")
      (if (= upgrade protocol)
        http
        (throw (ex-info "invalid upgrade" {:reason ::invalid-upgrade :upgrade upgrade})))
      (throw (ex-info "invalid connection" {:reason ::invalid-connection :connection connection})))))

;;; proxy

(defmethod server/mk-proxy-client :http [server {:keys [headers]} host port callback]
  (let [{is :input-stream os :output-stream} server
        hostport (http/pack-hostport host port)
        headers (merge {"host" hostport} headers)]
    (st/write-struct http/st-http-req os {:method "CONNECT" :path hostport :headers headers})
    (st/flush os)
    (let [resp (-> (st/read-struct http/st-http-resp is) valid-version (valid-status "200"))]
      (callback (assoc server :http/resp resp)))))

(defmethod server/mk-proxy-server :http [client _opts callback]
  (let [{is :input-stream os :output-stream} client
        {:keys [method] :as req} (-> (st/read-struct http/st-http-req is) valid-version)]
    (if (= "connect" (str/lower-case method))
      ;; connect
      (let [{:keys [path]} req
            [host port] (http/unpack-hostport path)]
        (st/write-struct http/st-http-resp os {:headers {"connection" "close"}})
        (st/flush os)
        (callback (assoc client :http/req req :host host :port (or port 443))))
      ;; get, post, ...
      (let [{:keys [headers]} req
            [host port] (or (some-> (get headers "host") http/unpack-hostport)
                            (throw (ex-info "no hostport" {:reason ::no-hostport})))
            ;; remove proxy- headers
            headers (->> headers
                         (remove
                          (fn [[k _v]]
                            (str/starts-with? k "proxy-")))
                         (into {}))
            req-bytes (st/pack http/st-http-req (assoc req :headers headers))
            req-is (ByteArrayInputStream. req-bytes)
            is (SequenceInputStream. req-is is)]
        (callback (assoc client :input-stream is :http/req req :host host :port (or port 80)))))))

;;; websocket

;;;; handshake

(defn mk-client-websocket
  "Make client websocket."
  [server opts]
  (let [{is :input-stream os :output-stream} server
        {:keys [path headers] :or {path "/"}} opts
        headers (merge
                 headers
                 {"upgrade" "websocket"
                  "connection" "upgrade"
                  "sec-websocket-key" (b/bytes->base64 (b/rand 16))
                  "sec-websocket-version" "13"})]
    (st/write-struct http/st-http-req os {:path path :headers headers})
    (st/flush os)
    (let [resp (-> (st/read-struct http/st-http-resp is)
                   valid-version
                   (valid-status "101")
                   (valid-connection "websocket"))]
      (merge (ws/mk-websocket server true) {:http-resp resp}))))

(defn mk-server-websocket
  "Make server websocket."
  [client opts]
  (let [{is :input-stream os :output-stream} client
        {:keys [headers]} opts
        req (-> (st/read-struct http/st-http-req is)
                valid-version
                (valid-method "get")
                (valid-connection "websocket"))
        accept (-> req (get-in [:headers "sec-websocket-key"]) ws/websocket-key->accept)
        headers (merge
                 headers
                 {"upgrade" "websocket"
                  "connection" "upgrade"
                  "sec-websocket-accept" accept})]
    (st/write-struct http/st-http-resp os {:status "101" :reason "Switching Protocols" :headers headers})
    (st/flush os)
    (merge (ws/mk-websocket client false) {:http-req req})))

;;;; stream

(defn websocket->input-stream
  "Convert websocket to input stream."
  ^InputStream [{:keys [read-fn]}]
  (st/read-fn->buffered-input-stream
   (fn []
     (when-let [{:keys [data]} (read-fn)]
       (if-not (zero? (b/length data))
         data
         (recur))))))

(defn websocket->output-stream
  "Convert websocket to output stream."
  ^OutputStream [{:keys [write-fn]}]
  (st/write-fn->buffered-output-stream
   (fn [b]
     (when-not (zero? (b/length b))
       (write-fn {:op WSFrame/OP_BINARY :fin? true :data b})))
   (fn []
     (write-fn {:op WSFrame/OP_CLOSE :fin? true :data (st/pack st/st-ushort-be 1000)}))))

(defn websocket->stream
  "Convert websocket to stream."
  [websocket]
  {:ws/websocket websocket
   :input-stream (websocket->input-stream websocket)
   :output-stream (websocket->output-stream websocket)})

(defmethod server/mk-wrap-client :ws [server opts callback]
  (callback
   (merge
    server
    (websocket->stream
     (mk-client-websocket server opts)))))

(defmethod server/mk-wrap-server :ws [client opts callback]
  (callback
   (merge
    client
    (websocket->stream
     (mk-server-websocket client opts)))))
