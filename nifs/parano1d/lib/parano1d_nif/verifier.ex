defmodule Parano1dNif.Verifier do
  @moduledoc "Bounded, network-free verification functions."
  @precompiled System.get_env("CHAIN_NIFS_MODE") == "precompiled"
  @on_load :load
  def load do
    base =
      if @precompiled do
        Parano1dNif.Precompiled.load_data()
        "precompiled/#{Parano1dNif.Precompiled.host_target!()}"
      else
        "native"
      end

    path =
      Application.app_dir(:parano1d_nif, "priv/#{base}/libparano1d_verify")
      |> String.to_charlist()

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
