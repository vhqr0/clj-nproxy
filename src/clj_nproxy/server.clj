(ns clj-nproxy.server
  "Proxy server."
  (:refer-clojure :exclude [resolve])
  (:require [clj-bytes.struct :as st]))

(set! clojure.core/*warn-on-reflection* true)

;;; bound

(defmulti mk-inbound
  "Make proxy inbound based on options, return closeable object.
  callback: accept {:keys [input-stream output-stream host port]}"
  (fn [opts _callback] (:type opts)))

(defmulti mk-outbound
  "Make proxy outbound based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [opts _client _callback] (:type opts)))

(defmulti edn->inbound-opts :type)
(defmulti edn->outbound-opts :type)
(defmethod edn->inbound-opts :default [opts] opts)
(defmethod edn->outbound-opts :default [opts] opts)

;;; resolve

(defmulti resolve
  "Resolve host based on options, return resolved host."
  (fn [opts _host] (:type opts)))

(defmulti edn->resolve-opts :type)
(defmethod edn->resolve-opts :default [opts] opts)

(defmethod mk-outbound :resolve [{:keys [outbound resolve-opts]} client callback]
  (let [client (cond-> client
                 (nil? (:resolved-host client))
                 (assoc :resolved-host (resolve resolve-opts (:host client))))]
    (mk-outbound outbound client callback)))

(defmethod edn->outbound-opts :resolve [opts]
  (-> opts
      (update :outbound edn->outbound-opts)
      (update :resolve-opts edn->resolve-opts)))

;;; net

(defmulti mk-net-client
  "Make net client based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [opts _callback] (:type opts)))

(defmulti mk-net-server
  "Make net server based on options, return closeable object.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [opts _callback] (:type opts)))

(defmulti edn->net-client-opts :type)
(defmulti edn->net-server-opts :type)
(defmethod edn->net-client-opts :default [opts] opts)
(defmethod edn->net-server-opts :default [opts] opts)

;;; wrap

(defmulti mk-wrap-client
  "Make wrap client based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [_server opts _callback] (:type opts)))

(defmulti mk-wrap-server
  "Make wrap server based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [_client opts _callback] (:type opts)))

(defmulti edn->wrap-client-opts :type)
(defmulti edn->wrap-server-opts :type)
(defmethod edn->wrap-client-opts :default [opts] opts)
(defmethod edn->wrap-server-opts :default [opts] opts)

(defmethod mk-net-client :wrap [{:keys [net-opts wrap-opts]} callback]
  (mk-net-client
   net-opts
   (fn [server]
     (mk-wrap-client server wrap-opts callback))))

(defmethod mk-net-server :wrap [{:keys [net-opts wrap-opts]} callback]
  (mk-net-server
   net-opts
   (fn [client]
     (mk-wrap-server client wrap-opts callback))))

(defmethod edn->net-client-opts :wrap [opts]
  (-> opts
      (update :net-opts edn->net-client-opts)
      (update :wrap-opts edn->wrap-client-opts)))

(defmethod edn->net-server-opts :wrap [opts]
  (-> opts
      (update :net-opts edn->net-server-opts)
      (update :wrap-opts edn->wrap-server-opts)))

;;; proxy

(defmulti mk-proxy-client
  "Make proxy client based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  (fn [_server opts _host _port _callback] (:type opts)))

(defmulti mk-proxy-server
  "Make proxy server based on options, block until callback finished.
  callback: accept {:keys [input-stream output-stream host port]}"
  (fn [_client opts _callback] (:type opts)))

(defmulti edn->proxy-client-opts :type)
(defmulti edn->proxy-server-opts :type)
(defmethod edn->proxy-client-opts :default [opts] opts)
(defmethod edn->proxy-server-opts :default [opts] opts)

(defmethod mk-inbound :proxy [{:keys [net-opts proxy-opts]} callback]
  (mk-net-server
   net-opts
   (fn [client]
     (mk-proxy-server client proxy-opts callback))))

(defmethod mk-outbound :proxy [{:keys [net-opts proxy-opts]} {:keys [host resolved-host port]} callback]
  (mk-net-client
   net-opts
   (fn [server]
     (mk-proxy-client server proxy-opts (or resolved-host host) port callback))))

(defmethod edn->inbound-opts :proxy [opts]
  (-> opts
      (update :net-opts edn->net-server-opts)
      (update :proxy-opts edn->proxy-server-opts)))

(defmethod edn->outbound-opts :proxy [opts]
  (-> opts
      (update :net-opts edn->net-client-opts)
      (update :proxy-opts edn->proxy-client-opts)))

;;; server

(defn start-server
  "Start proxy server."
  [opts]
  (let [{:keys [inbound outbound]} opts]
    (mk-inbound
     inbound
     (fn [client]
       (mk-outbound
        outbound client
        (fn [server]
          (st/pipe client server)))))))

(defn edn->server-opts
  [opts]
  (-> opts
      (update :inbound edn->inbound-opts)
      (update :outbound edn->outbound-opts)))
