class ImportsController < ApplicationController
  # YAML.load / Psych.load: arbitrary objects before Psych 4 (Ruby < 3.1).
  def load_yaml
    YAML.load(params[:config]) # expect-finding: rb.unsafe-yaml-load  covers: YAML.load / Psych.load
    Psych.load(request.body.read) # expect-finding: rb.unsafe-yaml-load  covers: YAML.load / Psych.load
    doc = params[:file].read
    YAML.load(doc, symbolize_names: true) # expect-finding: rb.unsafe-yaml-load  covers: YAML.load / Psych.load
  end

  def load_file
    YAML.load_file(params[:path]) # expect-finding: rb.unsafe-yaml-load  covers: YAML.load_file
    Psych.load_file("config/#{params[:name]}.yml") # expect-finding: rb.unsafe-yaml-load  covers: YAML.load_file
  end

  # unsafe_load on any non-literal input, request data or not.
  def unsafe_any
    YAML.unsafe_load(File.read(path_for_settings)) # expect-finding: rb.yaml-unsafe-load  covers: YAML.unsafe_load / Psych.unsafe_load
    Psych.unsafe_load_file(path_for_settings) # expect-finding: rb.yaml-unsafe-load  covers: YAML.unsafe_load / Psych.unsafe_load
    # Literal documents and literal-rooted config paths are not reported.
    YAML.unsafe_load("--- a: 1")
    YAML.unsafe_load(File.read(Rails.root.join("config", "settings.yml")))
    YAML.unsafe_load(File.read(Rails.root.join("config/x.yml")))
    YAML.unsafe_load_file(Rails.root.join("config/database.yml"))
    YAML.unsafe_load_file(File.expand_path("settings.yml", __dir__))
    YAML.unsafe_load(File.read(File.join(__dir__, "fixtures", "a.yml")))
    YAML.unsafe_load_file("#{__dir__}/seeds.yml")
    YAML.unsafe_load_file(Rails.root.join("config", name)) # expect-finding: rb.yaml-unsafe-load  covers: YAML.unsafe_load / Psych.unsafe_load
  end

  # Hardened: safe_load, fixed files, a literal document.
  def safe
    YAML.safe_load(params[:config])
    YAML.safe_load(params[:config], permitted_classes: [Date])
    YAML.load_file(Rails.root.join("config", "settings.yml"))
    YAML.load("--- a: 1")
    Psych.safe_load_file("config/app.yml")
  end
end
