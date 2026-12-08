require "zip"
require "rubygems/package"

class ArchivesController < ApplicationController
  # rubyzip: an entry name joined to the destination escapes it ("../").
  def extract_zip
    dest = Rails.root.join("tmp", "extract").to_s
    Zip::File.open(params[:archive].path) do |zip|
      zip.each do |entry|
        entry.extract(File.join(dest, entry.name)) # expect-finding: rb.zip-slip  covers: rubyzip
      end
    end
  end

  def write_entries
    zip = Zip::File.open("tmp/bundle.zip")
    zip.each do |entry|
      path = File.join("tmp/out", entry.name)
      FileUtils.mkdir_p(File.dirname(path)) # expect-finding: rb.zip-slip  covers: rubyzip
      File.open(path, "wb") { |f| f.write(entry.get_input_stream.read) } # expect-finding: rb.zip-slip  covers: rubyzip
    end
  end

  # A prefix check that is no containment check does not protect.
  def skip_macosx
    zip = Zip::File.open("tmp/bundle.zip")
    zip.each do |entry|
      next if entry.name.start_with?("__MACOSX")
      entry.extract(File.join("/tmp/out", entry.name)) # expect-finding: rb.zip-slip  covers: rubyzip
    end
  end

  # Zip::File#extract(entry, dest): an explicit destination is not checked.
  def file_extract
    Zip::File.open("x.zip") do |z|
      z.each { |e| z.extract(e, File.join("/tmp", e.name)) } # expect-finding: rb.zip-slip  covers: rubyzip
      z.each { |e| z.extract(e, "/tmp/fixed/out.bin") }
    end
  end

  def input_stream
    Zip::InputStream.open("tmp/bundle.zip") do |io|
      while (entry = io.get_next_entry)
        File.write(File.join("/tmp", entry.name), io.read) # expect-finding: rb.zip-slip  covers: rubyzip
      end
    end
  end

  # Gem::Package::TarReader: full_name is the archive's.
  def extract_tar
    Gem::Package::TarReader.new(Zlib::GzipReader.open("tmp/pkg.tgz")) do |tar|
      tar.each do |entry|
        File.write(File.join("tmp/pkg", entry.full_name), entry.read) # expect-finding: rb.zip-slip  covers: Gem::Package::TarReader
      end
    end
  end

  # Hardened: rubyzip's own check (no destination), basename, and a
  # containment check before writing.
  def safe
    Zip::File.open("tmp/bundle.zip") do |zip|
      zip.each do |entry|
        entry.extract
        entry.extract(File.join("tmp/out", File.basename(entry.name)))
        Rails.logger.info(entry.name)
      end
    end
  end

  def safe_expand_checked
    Zip::File.open("tmp/bundle.zip") do |zip|
      zip.each do |entry|
        path = File.join("tmp/out", entry.name)
        next unless File.expand_path(path).start_with?(File.expand_path("tmp/out"))
        entry.extract(path)
      end
    end
  end

  def safe_realpath_checked
    root = File.realpath("tmp/out")
    Zip::File.open("tmp/bundle.zip") do |zip|
      zip.each do |entry|
        path = File.expand_path(entry.name, root)
        raise "zip slip" unless path.start_with?(File.realpath(root))
        entry.extract(path)
      end
    end
  end

  def safe_checked
    dest = File.expand_path("tmp/out")
    Zip::File.open("tmp/bundle.zip") do |zip|
      zip.each do |entry|
        path = File.expand_path(File.join(dest, entry.name))
        raise "zip slip" unless path.start_with?(dest + File::SEPARATOR)
        entry.extract(path)
      end
    end
  end
end
