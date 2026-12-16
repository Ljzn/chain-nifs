defmodule Parano1dNif.Verifier do
  @moduledoc "Bounded, network-free verification functions."
  @on_load :load
  def load do
    path = :filename.join(:code.priv_dir(:parano1d_nif), ~c"native/libparano1d_verify")
    :erlang.load_nif(path, 0)
  end

  def snapshot(_header, _records), do: :erlang.nif_error(:not_loaded)

  def segment(_height, _segment, _digest, _length, _data, _slots),
    do: :erlang.nif_error(:not_loaded)

  def checksum(_bytes), do: :erlang.nif_error(:not_loaded)
  def unpack(_bytes, _count), do: :erlang.nif_error(:not_loaded)
  def header(_bytes), do: :erlang.nif_error(:not_loaded)
  def project(_bytes, _height, _hash), do: :erlang.nif_error(:not_loaded)
  def check(_headers, _height, _pin, _now, _proof), do: :erlang.nif_error(:not_loaded)
end
