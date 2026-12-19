package clj_vmess.core.java;

public interface IVMessDigest {
  IVMessDigest copy();

  void update(byte[] data);

  byte[] digest(byte[] data);
}
