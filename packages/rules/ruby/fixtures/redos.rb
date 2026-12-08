class User < ApplicationRecord
  validates :email, format: { with: /\A([\w+\-].?)+@[a-z\d\-]+(\.[a-z]+)*\.[a-z]+\z/i } # expect-finding: rb.redos  covers: validates format
  validates :username, format: { with: URI::MailTo::EMAIL_REGEXP }
  validates :handle, format: { with: /\A[a-z0-9_]{3,20}\z/ }

  NAME_RE = /\A(\w+\s?)+\z/ # expect-finding: rb.redos  covers: regex literal

  def check(input)
    input =~ /^(a+)+$/ # expect-finding: rb.redos  covers: regex literal
    %r{(x*)*y} =~ input # expect-finding: rb.redos  covers: regex literal
    input.match?(/(\d+)*-/) # expect-finding: rb.redos  covers: regex literal
    input.gsub(/(\s*,\s*)+$/, "") # expect-finding: rb.redos  covers: regex literal
    input.scan(/(?:[a-z0-9]+\.)+[a-z]+/) # expect-finding: rb.redos  covers: regex literal
    Regexp.new("(a|aa)+(b+)+") # expect-finding: rb.redos  covers: Regexp.new
    Regexp.new('([a-z]+)*\.') # expect-finding: rb.redos  covers: Regexp.new
  end

  # Linear patterns, possessive groups, and constants.
  def safe(input)
    input =~ /\A\d+\z/
    input.match?(/\A[a-z]+(-[a-z]+)?\z/)
    input.gsub(/\s+/, " ")
    input.split(/,\s*/)
    input =~ /(a++)+$/
    input.match?(URI::MailTo::EMAIL_REGEXP)
    Regexp.new(Regexp.escape(input))
    Regexp.new("\\A\\d{4}\\z")
    label = "(a+)+"
  end
end
