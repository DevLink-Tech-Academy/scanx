class UploadsController < ApplicationController
  # The client-supplied file name picks the destination path.
  def create
    upload = params[:file]
    File.open(Rails.root.join("public", "uploads", upload.original_filename), "wb") do |f| # expect-finding: rb.file-upload-path  covers: File.open / File.write
      f.write(upload.read)
    end
    File.write("storage/#{upload.original_filename}", upload.read) # expect-finding: rb.file-upload-path  covers: File.open / File.write
    File.binwrite(File.join("storage", params[:avatar].original_filename), params[:avatar].read) # expect-finding: rb.file-upload-path  covers: File.open / File.write
  end

  def move
    upload = params[:document]
    FileUtils.mv(upload.tempfile.path, "uploads/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: FileUtils.mv / cp
    FileUtils.cp(upload.tempfile, File.join(upload_dir, upload.original_filename)) # expect-finding: rb.file-upload-path  covers: FileUtils.mv / cp
  end

  def stream
    upload = params[:file]
    IO.copy_stream(upload, Rails.root.join("uploads", upload.original_filename)) # expect-finding: rb.file-upload-path  covers: IO.copy_stream
  end

  def keyword_mode
    upload = params[:file]
    File.open("/srv/#{upload.original_filename}", mode: "w") { |f| f.write(upload.read) } # expect-finding: rb.file-upload-path  covers: File.open / File.write
    File.new("uploads/#{upload.original_filename}", mode: "ab", encoding: "BINARY") # expect-finding: rb.file-upload-path  covers: File.open / File.write
    IO.binwrite("uploads/#{upload.original_filename}", upload.read) # expect-finding: rb.file-upload-path  covers: File.open / File.write
    File.open("uploads/#{upload.original_filename}", File::WRONLY | File::CREAT) # expect-finding: rb.file-upload-path  covers: File.open / File.write
  end

  def create_entries
    upload = params[:file]
    FileUtils.touch("uploads/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: FileUtils.touch / mkdir_p / Dir.mkdir
    FileUtils.mkdir_p(File.join("uploads", upload.original_filename)) # expect-finding: rb.file-upload-path  covers: FileUtils.touch / mkdir_p / Dir.mkdir
    FileUtils.mkdir("uploads/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: FileUtils.touch / mkdir_p / Dir.mkdir
    Dir.mkdir("uploads/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: FileUtils.touch / mkdir_p / Dir.mkdir
  end

  def rename
    upload = params[:file]
    File.rename(upload.tempfile.path, "uploads/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: File.rename / symlink / link
    File.symlink(upload.tempfile.path, "public/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: File.rename / symlink / link
    File.link(upload.tempfile.path, "public/#{upload.original_filename}") # expect-finding: rb.file-upload-path  covers: File.rename / symlink / link
  end

  # Hardened: basename, a sanitized ActiveStorage name, a server-generated
  # name; the client name only in a log or a record.
  def safe
    upload = params[:file]
    File.open(Rails.root.join("uploads", File.basename(upload.original_filename)), "wb") { |f| f.write(upload.read) }
    File.write("storage/#{ActiveStorage::Filename.new(upload.original_filename).sanitized}", upload.read)
    FileUtils.mv(upload.tempfile.path, "uploads/#{SecureRandom.uuid}")
    Document.create!(name: upload.original_filename)
    File.read(Rails.root.join("uploads", "index.txt"))
    File.open("/srv/#{File.basename(upload.original_filename)}", mode: "w") { |f| f.write(upload.read) }
    FileUtils.touch("uploads/#{File.basename(upload.original_filename)}")
    FileUtils.mkdir_p(File.join("uploads", ActiveStorage::Filename.new(upload.original_filename).sanitized))
    Dir.mkdir("uploads/#{File.basename(upload.original_filename)}")
    File.rename(upload.tempfile.path, "uploads/#{File.basename(upload.original_filename)}")
  end
end
