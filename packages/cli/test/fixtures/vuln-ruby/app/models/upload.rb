class Upload
  UPLOAD_DIR = "storage/uploads"

  # Seeded (cross-file sink): the client-supplied name picks the written path
  # (rb.file-upload-path) and reaches a shell command line (rb.cmd-injection,
  # tainted from FilesController#create's params[:file]).
  def self.store(file)
    dir = UPLOAD_DIR
    path = "#{dir}/#{file.original_filename}"
    File.open("#{dir}/#{file.original_filename}", "wb") { |f| f.write(file.read) } # seeded: rb.file-upload-path
    system("convert #{path}") # seeded: rb.cmd-injection
  end

  # Safe twin: a basename under a fixed directory, shell-escaped.
  def self.store_safely(file)
    path = File.join(UPLOAD_DIR, File.basename(file.original_filename))
    File.open(path, "wb") { |f| f.write(file.read) }
    system("convert #{Shellwords.escape(path)}")
  end
end
